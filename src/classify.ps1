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

function Resolve-WatchClassified {
    param(
        $Marker,
        [bool]$TextLike,
        [string]$StringScan,
        [bool]$ExtensionHit,
        [double]$Entropy,
        [int64]$Length,
        $Prior,
        [bool]$FirstRootScan,
        [string]$CurrentHash,
        [string[]]$AllLiterals
    )
    $already = @()
    $priorHash = $null
    $known = $false
    if ($null -ne $Prior -and $Prior.state -eq 'baselined' -and -not [string]::IsNullOrWhiteSpace([string]$Prior.sha256)) {
        $known = $true
        $priorHash = [string]$Prior.sha256
        if ($Prior.ContainsKey('literals') -and $null -ne $Prior.literals) { $already = @($Prior.literals) }
    }
    $newLiterals = @()
    if ($null -ne $AllLiterals) {
        foreach ($literal in $AllLiterals) {
            if ($already -notcontains $literal) { $newLiterals += $literal }
        }
    }
    $entropyHit = ($Length -ge 256 -and $Entropy -ge 7.2)
    $absent = $null -eq $Prior
    $hit = $false
    $log = $false
    if (-not $FirstRootScan -and $Marker -ne 'excluded') {
        if ($absent -and ($ExtensionHit -or $entropyHit)) { $hit = $true }
        elseif (($absent -or $known) -and $newLiterals.Count -gt 0) { $hit = $true }
        elseif ($known -and $null -ne $priorHash -and $priorHash -ne $CurrentHash -and $newLiterals.Count -eq 0) { $log = $true }
    }
    $stored = New-Object System.Collections.Generic.List[string]
    foreach ($literal in $already) { $stored.Add($literal) }
    foreach ($literal in $newLiterals) { $stored.Add($literal) }
    return @{
        Hit = $hit
        Log = $log
        Marker = $Marker
        StringScan = $StringScan
        Literals = @($stored.ToArray())
        NewLiterals = @($newLiterals)
    }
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
    $allLiterals = @()
    if ($textLike) {
        $allLiterals = @(Get-LoaderLiterals -Text ([Text.Encoding]::UTF8.GetString($Bytes)) -Already @())
    }
    $currentHash = $(if (-not [string]::IsNullOrEmpty($Sha256)) { $Sha256 } else { Get-ContentHash $Bytes })
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    $extensionHit = $script:PayloadExtensions -contains $ext
    return Resolve-WatchClassified -Marker $marker -TextLike $textLike -StringScan $stringScan -ExtensionHit $extensionHit -Entropy $Entropy -Length $Length -Prior $Prior -FirstRootScan:$FirstRootScan -CurrentHash $currentHash -AllLiterals $allLiterals
}

function Invoke-WatchClassifyProbe {
    param($Probe, $Prior, [bool]$FirstRootScan)
    $stringScan = $(if ($Probe.TextLike) { 'text' } else { 'skipped' })
    $allLiterals = @()
    if ($Probe.TextLike -and $null -ne $Probe.Literals) { $allLiterals = @($Probe.Literals) }
    return Resolve-WatchClassified -Marker $Probe.Marker -TextLike ([bool]$Probe.TextLike) -StringScan $stringScan -ExtensionHit ([bool]$Probe.ExtensionHit) -Entropy ([double]$Probe.Entropy) -Length ([int64]$Probe.Length) -Prior $Prior -FirstRootScan:$FirstRootScan -CurrentHash ([string]$Probe.Sha256) -AllLiterals $allLiterals
}

function Get-ContentHash {
    param([byte[]]$Bytes)
    Initialize-WatchScanNative
    return [WatchScanNative]::Sha256Hex($Bytes)
}
