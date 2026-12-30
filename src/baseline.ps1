Set-StrictMode -Version Latest

function ConvertTo-BaselineKey {
    param([string]$RootPath, [string]$FilePath, [bool]$RootIsFile)
    if ($RootIsFile) { return [IO.Path]::GetFileName($FilePath) }
    $rel = $FilePath.Substring($RootPath.TrimEnd('\').Length).TrimStart('\')
    $parts = @($rel -split '\\')
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = $false
    foreach ($part in $parts) {
        if (-not $removed -and $part -like 'app-*') { $removed = $true; continue }
        $kept.Add($part)
    }
    return ($kept -join '\')
}

function Get-ShannonEntropy {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return 0.0 }
    $counts = New-Object 'int[]' 256
    foreach ($b in $Bytes) { $counts[$b]++ }
    $entropy = 0.0
    $n = [double]$Bytes.Length
    foreach ($count in $counts) {
        if ($count -le 0) { continue }
        $p = $count / $n
        $entropy -= $p * [Math]::Log($p, 2)
    }
    return $entropy
}

function Read-SharedBytes {
    param([string]$Path)
    $stream = $null
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $length = $stream.Length
        $buffer = New-Object byte[] $length
        $read = 0
        while ($read -lt $length) {
            $n = $stream.Read($buffer, $read, $length - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        $stream.Dispose()
        $stream = $null
        $after = (Get-Item -LiteralPath $Path).Length
        if ($read -ne $length -or $after -ne $length) { return @{ Ok = $false } }
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            $digest = ([BitConverter]::ToString($hash.ComputeHash($buffer))).Replace('-', '').ToLowerInvariant()
        }
        finally { $hash.Dispose() }
        return @{
            Ok = $true
            Length = [int64]$length
            Sha256 = $digest
            Entropy = (Get-ShannonEntropy $buffer)
            Bytes = $buffer
        }
    }
    catch {
        return @{ Ok = $false }
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Test-ReparsePath {
    param([string]$Path)
    try {
        $current = $Path
        while (-not [string]::IsNullOrWhiteSpace($current)) {
            if (Test-Path -LiteralPath $current) {
                $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
            }
            $parent = Split-Path -Parent $current
            if ($parent -eq $current) { break }
            $current = $parent
        }
    }
    catch { return $false }
    return $false
}

function Get-VersionToken {
    param([string]$RootPath, [bool]$IsFile, [string]$VersionHint, [ref]$ReadFailed)
    if (-not [string]::IsNullOrWhiteSpace($VersionHint)) { return $VersionHint }
    $probe = $(if ($IsFile) { Split-Path -Parent $RootPath } else { $RootPath })
    if ([string]::IsNullOrWhiteSpace($probe)) { return $null }
    $leaf = Split-Path -Leaf $probe
    if ($leaf -like 'app-*') { return $leaf }
    foreach ($rel in @('resources\app\package.json', 'package.json')) {
        $pkg = Join-Path $probe $rel
        if (Test-Path -LiteralPath $pkg) {
            try {
                $json = Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json
                if ($json.PSObject.Properties.Name -contains 'version' -and -not [string]::IsNullOrWhiteSpace([string]$json.version)) {
                    return [string]$json.version
                }
            }
            catch {
                if ($ReadFailed) { $ReadFailed.Value = $true }
                return $null
            }
        }
    }
    $exe = $(if ($IsFile) { $RootPath } else { $null })
    if (-not $exe) {
        $named = @(Get-ChildItem -LiteralPath $probe -Filter *.exe -File -ErrorAction SilentlyContinue)
        if ($named.Count -ge 1) { $exe = $named[0].FullName }
    }
    if ($exe -and (Test-Path -LiteralPath $exe)) {
        $version = [string](Get-Item -LiteralPath $exe).VersionInfo.FileVersion
        if (-not [string]::IsNullOrWhiteSpace($version)) { return $version }
    }
    return $null
}

function Get-BaselinePath {
    param([string]$StoreRoot, [string]$Id)
    return (Join-Path $StoreRoot "baselines\$Id.json")
}

function Read-BaselineFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

function Get-FileIdentity {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Write-BaselineFile {
    param([string]$Path, $Document, $ExpectedIdentity)
    $dir = Split-Path -Parent $Path
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $current = Get-FileIdentity $Path
    if ($ExpectedIdentity -ne $current) {
        return $false
    }
    $tmp = "$Path.tmp"
    $json = $Document | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($tmp, $json)
    if ((Get-FileIdentity $Path) -ne $ExpectedIdentity) {
        Remove-Item -LiteralPath $tmp -Force
        return $false
    }
    Move-Item -LiteralPath $tmp -Destination $Path -Force
    return $true
}

function ConvertTo-ExtendedPath {
    param([string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\?\')) { return $full }
    if ($full.StartsWith('\\')) { return '\\?\UNC\' + $full.Substring(2) }
    return '\\?\' + $full
}

function ConvertFrom-ExtendedPath {
    param([string]$Path)
    if ($Path.StartsWith('\\?\UNC\')) { return '\\' + $Path.Substring(8) }
    if ($Path.StartsWith('\\?\')) { return $Path.Substring(4) }
    return $Path
}

function Get-Inventory {
    param([string]$RootPath, [bool]$IsFile)
    if ($IsFile) {
        if (-not (Test-Path -LiteralPath $RootPath)) { return @{ Status = 'unresolved'; Files = @() } }
        if (Test-ReparsePath $RootPath) { return @{ Status = 'unseen'; Files = @() } }
        return @{ Status = 'ok'; Files = @($RootPath) }
    }
    if (-not (Test-Path -LiteralPath $RootPath)) { return @{ Status = 'unresolved'; Files = @() } }
    if (Test-ReparsePath $RootPath) { return @{ Status = 'unseen'; Files = @() } }
    try {
        $files = [System.Collections.Generic.List[string]]::new()
        $stack = [System.Collections.Generic.Stack[string]]::new()
        $stack.Push((ConvertTo-ExtendedPath $RootPath))
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
                $attr = [IO.File]::GetAttributes($child)
                if ($attr -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($attr -band [IO.FileAttributes]::Directory) { $stack.Push($child) }
                else { $files.Add((ConvertFrom-ExtendedPath $child)) }
            }
        }
        return @{ Status = 'ok'; Files = @($files) }
    }
    catch {
        return @{ Status = 'unseen'; Files = @() }
    }
}
