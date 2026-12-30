Set-StrictMode -Version Latest

$script:LoaderLiterals = @('wasm', 'WebAssembly', 'MachineGuid', 'Win32_BIOS', 'Tbsi_', 'GetAsyncKeyState', 'BitLocker', 'SecurityCenter2')
$script:PayloadExtensions = @('.bin', '.wasm', '.node', '.dll', '.exe')
$script:TextExtensions = @('.js', '.mjs', '.cjs', '.json', '.html')

function Get-ContentMarker {
    param([string]$Name, [byte[]]$Bytes)
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    if ($ext -in @('.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp', '.ttf', '.otf', '.woff', '.woff2', '.pak')) {
        return 'excluded'
    }
    if ($null -eq $Bytes -or $Bytes.Length -lt 4) { return $null }
    $head = ($Bytes[0..3] | ForEach-Object { $_.ToString('x2') }) -join ''
    $magic = @(
        '89504e47', 'ffd8ffe0', 'ffd8ffe1', 'ffd8ffdb', '47494638',
        '774f4646', '774f4632', '00010000', '4f54544f'
    )
    if ($head -in $magic) { return 'excluded' }
    return $null
}

function Test-TextLike {
    param([string]$Name, [byte[]]$Bytes, [bool]$AsarEntry)
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    $named = $ext -in $script:TextExtensions
    if (-not $named -and -not $AsarEntry) { return $false }
    if ($null -eq $Bytes) { return $false }
    if ($Bytes -contains [byte]0) { return $false }
    $text = [Text.Encoding]::UTF8.GetString($Bytes)
    return $text -notmatch '[^\t\r\n\x20-\x7E]'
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
        [bool]$AsarEntry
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
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    $extensionHit = $script:PayloadExtensions -contains $ext
    $entropyHit = ($Length -ge 256 -and $Entropy -ge 7.2)
    $absent = $null -eq $Prior
    $hit = $false
    $log = $false
    if (-not $FirstRootScan -and $marker -ne 'excluded') {
        if ($absent -and ($extensionHit -or $entropyHit)) { $hit = $true }
        elseif (($absent -or $known) -and $newLiterals.Count -gt 0) { $hit = $true }
        elseif ($known -and $null -ne $priorHash -and $priorHash -ne (Get-ContentHash $Bytes) -and $newLiterals.Count -eq 0) { $log = $true }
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
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
