Set-StrictMode -Version Latest

$script:LoaderLiterals = @('wasm', 'WebAssembly', 'MachineGuid', 'Win32_BIOS', 'Tbsi_', 'GetAsyncKeyState', 'BitLocker', 'SecurityCenter2')
$script:PayloadExtensions = @('.bin', '.wasm', '.node', '.dll', '.exe')
$script:TextExtensions = @('.js', '.mjs', '.cjs', '.json', '.html')

function Get-ContentMarker {
    param([string]$Name, [byte[]]$Bytes)
    Initialize-WatchScanNative
    if ([WatchScanNative]::ExcludedExtension($Name)) { return 'excluded' }
    if ($null -eq $Bytes -or $Bytes.Length -lt 4) { return $null }
    if ([WatchScanNative]::ExcludedMagic($Bytes)) { return 'excluded' }
    return $null
}

function Test-TextLike {
    param([string]$Name, [byte[]]$Bytes, [bool]$AsarEntry)
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    $named = $ext -in $script:TextExtensions
    if (-not $named -and -not $AsarEntry) { return $false }
    if ($null -eq $Bytes) { return $false }
    Initialize-WatchScanNative
    return [WatchScanNative]::IsText($Bytes)
}

function Get-LoaderLiterals {
    param([string]$Text, [string[]]$Already)
    $found = @()
    foreach ($literal in $script:LoaderLiterals) {
        if ($Text.Contains($literal) -and $Already -notcontains $literal) { $found += $literal }
    }
    return $found
}

function Invoke-WatchClassify {
    param(
        [string]$Name,
        [byte[]]$Bytes,
        [double]$Entropy,
        [int64]$Length,
        $Prior,
        [bool]$FirstRootScan,
        [bool]$AsarEntry,
        [string]$Sha256
    )
    $marker = Get-ContentMarker -Name $Name -Bytes $Bytes
    $textLike = Test-TextLike -Name $Name -Bytes $Bytes -AsarEntry $AsarEntry
    $stringScan = $(if ($textLike) { 'text' } elseif ($AsarEntry) { 'not-string-scannable' } else { 'skipped' })
    $already = @()
    $priorHash = $null
    $known = $false
    if ($null -ne $Prior -and $Prior.state -eq 'baselined' -and -not [string]::IsNullOrWhiteSpace([string]$Prior.sha256)) {
        $known = $true
        $priorHash = [string]$Prior.sha256
        if ($Prior.ContainsKey('literals') -and $null -ne $Prior.literals) { $already = @($Prior.literals) }
    }
    $newLiterals = @()
    if ($textLike) {
        $newLiterals = @(Get-LoaderLiterals -Text ([Text.Encoding]::UTF8.GetString($Bytes)) -Already $already)
    }
    $currentHash = $(if (-not [string]::IsNullOrEmpty($Sha256)) { $Sha256 } else { Get-ContentHash $Bytes })
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    $extensionHit = $script:PayloadExtensions -contains $ext
    $entropyHit = ($Length -ge 256 -and $Entropy -ge 7.2)
    $absent = $null -eq $Prior
    $hit = $false
    $log = $false
    if (-not $FirstRootScan -and $marker -ne 'excluded') {
        if ($absent -and ($extensionHit -or $entropyHit)) { $hit = $true }
        elseif (($absent -or $known) -and $newLiterals.Count -gt 0) { $hit = $true }
        elseif ($known -and $null -ne $priorHash -and $priorHash -ne $currentHash -and $newLiterals.Count -eq 0) { $log = $true }
    }
    $storedLiterals = @($already + $newLiterals | Select-Object -Unique)
    return @{
        Hit = $hit
        Log = $log
        Marker = $marker
        StringScan = $stringScan
        Literals = $storedLiterals
        NewLiterals = @($newLiterals)
    }
}

function Get-ContentHash {
    param([byte[]]$Bytes)
    Initialize-WatchScanNative
    return [WatchScanNative]::Sha256Hex($Bytes)
}
