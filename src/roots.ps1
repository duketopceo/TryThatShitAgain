Set-StrictMode -Version Latest

function Get-WatchCatalog {
    @(
        [pscustomobject]@{ Id = 'claude-desktop'; Product = 'Claude Desktop'; Class = 'strict'; Kind = 'appx'; AppxName = 'Claude' }
        [pscustomobject]@{ Id = 'claude-code'; Product = 'Claude Code'; Class = 'strict'; Kind = 'file'; Path = 'C:\Users\kimba\.local\bin\claude.exe' }
        [pscustomobject]@{ Id = 'codex'; Product = 'Codex'; Class = 'strict'; Kind = 'appx'; AppxName = 'OpenAI.Codex' }
        [pscustomobject]@{ Id = 'codex-data'; Product = 'Codex'; Class = 'quiet'; Kind = 'path'; Path = (Join-Path $env:LOCALAPPDATA 'OpenAI\Codex') }
        [pscustomobject]@{ Id = 'chatgpt'; Product = 'ChatGPT desktop'; Class = 'strict'; Kind = 'appx'; AppxName = 'OpenAI.ChatGPT-Desktop' }
        [pscustomobject]@{ Id = 'opencode-desktop'; Product = 'OpenCode desktop'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $env:LOCALAPPDATA 'Programs\ai.opencode.desktop') }
        [pscustomobject]@{ Id = 'opencode-cli'; Product = 'OpenCode CLI'; Class = 'strict'; Kind = 'npm'; Shims = @('opencode', 'opencode2') }
        [pscustomobject]@{ Id = 'antigravity-cli'; Product = 'Antigravity CLI'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $env:LOCALAPPDATA 'agy\bin') }
        [pscustomobject]@{ Id = 'antigravity-ide'; Product = 'Antigravity IDE'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $env:LOCALAPPDATA 'Programs\Antigravity IDE') }
        [pscustomobject]@{ Id = 'grok-editor'; Product = 'Grok Build'; RootName = 'editor'; Class = 'strict'; Kind = 'path'; Path = 'C:\Program Files\cursor' }
        [pscustomobject]@{ Id = 'grok-terminal'; Product = 'Grok Build'; RootName = 'terminal'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $env:USERPROFILE '.grok\bin') }
        [pscustomobject]@{ Id = 'grok-other'; Product = 'Grok Build'; RootName = 'other'; Class = 'quiet'; Kind = 'path'; Path = (Join-Path $env:USERPROFILE '.grok') }
        [pscustomobject]@{ Id = 'devin'; Product = 'Devin'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $env:LOCALAPPDATA 'Programs\Devin') }
        [pscustomobject]@{ Id = 'droid'; Product = 'Factory Droid'; Class = 'strict'; Kind = 'npm-launcher'; Shims = @('droid') }
        [pscustomobject]@{ Id = 'perplexity'; Product = 'Perplexity'; Class = 'strict'; Kind = 'appx'; AppxName = 'PerplexityAI.PerplexityApp' }
    )
}

function Get-HitProduct {
    param($Entry)
    return [string]$Entry.Product
}

function Resolve-NpmCmdTarget {
    param([string]$CmdPath)
    if (-not (Test-Path -LiteralPath $CmdPath)) { return $null }
    $text = Get-Content -LiteralPath $CmdPath -Raw
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $dir = Split-Path -Parent ([IO.Path]::GetFullPath($CmdPath))
    foreach ($match in [regex]::Matches($text, '"([^"]+)"')) {
        $raw = $match.Groups[1].Value
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $expanded = [regex]::Replace($raw, '(?i)%~?dp0%', { param($m) $dir })
        if ($expanded -match '%') { continue }
        if (-not [IO.Path]::IsPathRooted($expanded)) { continue }
        $leaf = [IO.Path]::GetFileName($expanded)
        if ($leaf -ieq 'node.exe' -or $leaf -ieq 'node' -or $leaf -ieq 'cmd.exe') { continue }
        if (Test-Path -LiteralPath $expanded) { return $expanded }
    }
    return $null
}

function Resolve-LauncherExecutable {
    param([string]$ScriptPath)
    if (-not (Test-Path -LiteralPath $ScriptPath)) { return $null }
    if ([IO.Path]::GetExtension($ScriptPath) -ieq '.exe') { return $ScriptPath }
    $text = Get-Content -LiteralPath $ScriptPath -Raw
    $match = [regex]::Match($text, '"([^"]+\.exe)"', 'IgnoreCase')
    if (-not $match.Success) { return $null }
    $exe = $match.Groups[1].Value
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    return $exe
}

function Find-WatchPlatformExecutable {
    param([string]$ScriptPath, [string]$ShimName)
    if ([string]::IsNullOrWhiteSpace($ShimName)) { return $null }
    if (-not (Test-Path -LiteralPath $ScriptPath)) { return $null }
    $cursor = Split-Path -Parent ([IO.Path]::GetFullPath($ScriptPath))
    $modules = $null
    while (-not [string]::IsNullOrWhiteSpace($cursor)) {
        if ([IO.Path]::GetFileName($cursor) -ieq 'node_modules') { $modules = $cursor; break }
        $next = Split-Path -Parent $cursor
        if ($next -eq $cursor) { break }
        $cursor = $next
    }
    if ($null -eq $modules) { return $null }
    $dirs = @(Get-ChildItem -LiteralPath $modules -Directory -Depth 2 -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*-win32-x64' })
    foreach ($dir in $dirs) {
        $candidate = Join-Path $dir.FullName ("bin\$ShimName.exe")
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function ConvertTo-ProductRoot {
    param([string]$ExecutablePath)
    $dir = Split-Path -Parent $ExecutablePath
    $name = [IO.Path]::GetFileNameWithoutExtension($ExecutablePath)
    $others = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object {
            $_.Extension -match '^\.(exe|dll|node|wasm|bin)$' -and $_.BaseName -ne $name
        })
    if ($others.Count -gt 0) {
        return @{ Path = $ExecutablePath; IsFile = $true }
    }
    return @{ Path = $dir; IsFile = $false }
}

function Resolve-WatchCatalog {
    param(
        $Catalog = (Get-WatchCatalog),
        [hashtable]$Appx,
        [string]$NpmRoot = (Join-Path $env:APPDATA 'npm'),
        [hashtable]$PathOverrides
    )
    $resolved = @()
    foreach ($entry in $Catalog) {
        $item = [ordered]@{
            Id = $entry.Id
            Product = Get-HitProduct $entry
            RootName = $(if ($entry.PSObject.Properties.Name -contains 'RootName') { $entry.RootName } else { $null })
            Class = $entry.Class
            Status = 'unresolved'
            Path = $null
            IsFile = $false
            VersionHint = $null
            UnresolvedShims = @()
        }
        if ($PathOverrides -and $PathOverrides.ContainsKey($entry.Id)) {
            $over = $PathOverrides[$entry.Id]
            $item.Path = $over.Path
            $item.IsFile = [bool]$over.IsFile
            $item.Status = 'resolved'
            if ($over.ContainsKey('VersionHint')) { $item.VersionHint = $over.VersionHint }
            $resolved += [pscustomobject]$item
            continue
        }
        switch ($entry.Kind) {
            'appx' {
                $pkg = $null
                if ($null -ne $Appx) {
                    if ($Appx.ContainsKey($entry.AppxName)) { $pkg = $Appx[$entry.AppxName] }
                }
                else {
                    $found = @(Get-AppxPackage | Where-Object { $_.Name -eq $entry.AppxName })
                    if ($found.Count -eq 1) {
                        $pkg = @{ InstallLocation = $found[0].InstallLocation; Version = [string]$found[0].Version }
                    }
                }
                $missing = $false
                $denied = $false
                if ($pkg -is [System.Collections.IDictionary]) {
                    if ($pkg.Contains('Missing')) { $missing = [bool]$pkg['Missing'] }
                    if ($pkg.Contains('AccessDenied')) { $denied = [bool]$pkg['AccessDenied'] }
                }
                if ($null -eq $pkg -or $missing) {
                    $item.Status = 'unresolved'
                }
                elseif ($denied) {
                    $item.Status = 'unresolved'
                }
                elseif ([string]::IsNullOrWhiteSpace([string]$pkg.InstallLocation)) {
                    $item.Status = 'unresolved'
                }
                else {
                    $item.Path = [string]$pkg.InstallLocation
                    $item.VersionHint = [string]$pkg.Version
                    $item.Status = 'resolved'
                    $item.IsFile = $false
                }
            }
            'file' {
                $item.Path = $entry.Path
                $item.IsFile = $true
                if (Test-Path -LiteralPath $entry.Path) { $item.Status = 'resolved' } else { $item.Status = 'unresolved' }
            }
            'path' {
                $item.Path = $entry.Path
                $item.IsFile = $false
                if (Test-Path -LiteralPath $entry.Path) { $item.Status = 'resolved' } else { $item.Status = 'unresolved' }
            }
            'npm' {
                $targets = @()
                foreach ($shim in @($entry.Shims)) {
                    $cmd = Join-Path $NpmRoot "$shim.cmd"
                    $target = Resolve-NpmCmdTarget $cmd
                    if (-not $target) { $item.UnresolvedShims += $shim; continue }
                    $targets += $target
                }
                $unique = @($targets | Select-Object -Unique)
                if ($unique.Count -eq 0) { $item.Status = 'unresolved' }
                else {
                    $chosen = ConvertTo-ProductRoot $unique[0]
                    $item.Path = $chosen.Path
                    $item.IsFile = $chosen.IsFile
                    $item.Status = 'resolved'
                }
            }
            'npm-launcher' {
                $any = $false
                foreach ($shim in @($entry.Shims)) {
                    $cmd = Join-Path $NpmRoot "$shim.cmd"
                    $script = Resolve-NpmCmdTarget $cmd
                    if (-not $script) { $item.UnresolvedShims += $shim; continue }
                    $exe = Resolve-LauncherExecutable $script
                    if (-not $exe) { $exe = Find-WatchPlatformExecutable -ScriptPath $script -ShimName $shim }
                    if (-not $exe) { $item.UnresolvedShims += $shim; continue }
                    $chosen = ConvertTo-ProductRoot $exe
                    $item.Path = $chosen.Path
                    $item.IsFile = $chosen.IsFile
                    $item.Status = 'resolved'
                    $any = $true
                }
                if (-not $any) { $item.Status = 'unresolved' }
            }
        }
        $resolved += [pscustomobject]$item
    }
    return $resolved
}
