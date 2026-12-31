Set-StrictMode -Version Latest

function Copy-BaselineRecord {
    param($Value)
    $names = @($Value.PSObject.Properties.Name)
    $sha = $null
    if ($names -contains 'sha256' -and -not [string]::IsNullOrWhiteSpace([string]$Value.sha256)) {
        $sha = [string]$Value.sha256
    }
    $length = $null
    if ($names -contains 'length' -and $null -ne $Value.length) { $length = [int64]$Value.length }
    $entropy = $null
    if ($names -contains 'entropy' -and $null -ne $Value.entropy) { $entropy = [double]$Value.entropy }
    $literals = @()
    if ($names -contains 'literals' -and $null -ne $Value.literals) { $literals = @($Value.literals) }
    $stringScan = $null
    if ($names -contains 'stringScan' -and $null -ne $Value.stringScan) { $stringScan = [string]$Value.stringScan }
    $marker = $null
    if ($names -contains 'marker' -and -not [string]::IsNullOrWhiteSpace([string]$Value.marker)) { $marker = [string]$Value.marker }
    return @{
        state = [string]$Value.state
        sha256 = $sha
        length = $length
        entropy = $entropy
        literals = $literals
        stringScan = $stringScan
        marker = $marker
    }
}

function New-ClassifiedRecord {
    param($Class, [byte[]]$Bytes, [double]$Entropy, [string]$Sha256, [int64]$Length)
    if ($null -eq $Length -or $Length -le 0) { $Length = [int64]$Bytes.LongLength }
    return @{
        state = 'baselined'
        sha256 = $Sha256
        length = $Length
        entropy = $Entropy
        literals = @($Class.Literals)
        stringScan = $Class.StringScan
        marker = $Class.Marker
    }
}

function Add-ClassifiedOutcome {
    param($Pending, $Class, [string]$Product, [string]$Path, [int64]$ByteCount, [double]$Entropy)
    $time = (Get-Date).ToString('o')
    if ($Class.Hit) {
        $Pending.Add(@{
            type = 'hit'
            time = $time
            product = $Product
            path = $Path
            bytes = $ByteCount
            entropy = $Entropy
            literals = @($Class.NewLiterals)
        })
        return 1
    }
    if ($Class.Log) {
        $Pending.Add(@{ type = 'log'; time = $time; path = $Path })
    }
    return 0
}

function Get-WatchRecordField {
    param($Record, [string]$Name)
    if ($null -eq $Record) { return $null }
    if (@($Record.PSObject.Properties.Name) -notcontains $Name) { return $null }
    return $Record.$Name
}

function Start-DefaultWatchToast {
    param($Note)
    $literals = @()
    $literalValue = Get-WatchRecordField $Note 'literals'
    if ($null -ne $literalValue) { $literals = @($literalValue) }
    $productText = [string](Get-WatchRecordField $Note 'product')
    $pathText = [string](Get-WatchRecordField $Note 'path')
    $xml = New-WatchToastXml -Product $productText -Path $pathText -Literals $literals
    $file = Join-Path ([IO.Path]::GetTempPath()) ("caw-toast-" + [guid]::NewGuid().ToString('n') + '.xml')
    [IO.File]::WriteAllText($file, $xml)
    $proc = $null
    try {
        $helper = Join-Path $PSScriptRoot 'toast.ps1'
        $start = Get-WatchToastProcessStart -XmlPath $file -HelperPath $helper
        $proc = Start-Process -FilePath $start.FileName -ArgumentList $start.Arguments -PassThru -WindowStyle Hidden
        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill() } catch { }
            return 1
        }
        return $proc.ExitCode
    }
    catch {
        return 1
    }
    finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-WatchScan {
    param(
        [string]$StoreRoot,
        $Catalog,
        [hashtable]$Appx,
        [string]$NpmRoot,
        [hashtable]$PathOverrides,
        $ToastLauncher,
        [string]$ProgramsDirectory,
        $ProcessElevated
    )
    $store = Initialize-WatchStore $StoreRoot
    $roots = Resolve-WatchCatalog -Catalog $Catalog -Appx $Appx -NpmRoot $NpmRoot -PathOverrides $PathOverrides
    foreach ($root in $roots) {
        if ($root.Status -ne 'resolved') { continue }
        if (Test-StoreOverlapsRoot -StoreRoot $store -RootPath $root.Path -IsFile $root.IsFile) {
            Add-WatchNote -StoreRoot $store -Record @{
                type = 'status'
                time = (Get-Date).ToString('o')
                refused = 'store-overlaps-watch-root'
                roots = @()
                counts = @{ files = 0; unresolved = 0; unseen = 0 }
            }
            return @{ Refused = $true; Store = $store }
        }
    }
    $lock = Open-ScanLock $store
    if ($null -eq $lock) { return @{ Locked = $true; Store = $store } }
    $rows = @()
    $unresolved = 0
    $unseen = 0
    $fileCount = 0
    $hitCount = 0
    try {
        foreach ($root in $roots) {
          try {
            if ($root.Class -eq 'quiet') {
                $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = $(if ($root.Status -eq 'resolved') { 'quiet' } else { 'unresolved' }) }
                if ($root.Status -ne 'resolved') { $unresolved++ }
                continue
            }
            if ($root.Status -eq 'unresolved') {
                $unresolved++
                $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'unresolved' }
                continue
            }
            $baselinePath = Get-BaselinePath $store $root.Id
            $identity = Get-FileIdentity $baselinePath
            $existing = Read-BaselineFile $baselinePath
            $inventory = Get-Inventory -RootPath $root.Path -IsFile $root.IsFile
            if ($inventory.Status -ne 'ok') {
                $unseen++
                $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'unseen' }
                continue
            }
            $firstRootScan = $null -eq $existing
            $paths = [ordered]@{}
            if ($null -ne $existing -and $existing.PSObject.Properties.Name -contains 'paths' -and $null -ne $existing.paths) {
                foreach ($prop in $existing.paths.PSObject.Properties) {
                    $paths[$prop.Name] = Copy-BaselineRecord $prop.Value
                }
            }
            $seen = New-Object 'System.Collections.Generic.HashSet[string]'
            $preserve = New-Object 'System.Collections.Generic.HashSet[string]'
            $pending = New-Object System.Collections.Generic.List[object]
            foreach ($file in @($inventory.Files)) {
                $key = ConvertTo-BaselineKey -RootPath $root.Path -FilePath $file -RootIsFile $root.IsFile
                $isAsar = [IO.Path]::GetExtension($file).Equals('.asar', [StringComparison]::OrdinalIgnoreCase)
                $read = Read-SharedBytes $file
                if (-not $read.Ok) {
                    if (-not $paths.Contains($key)) {
                        $paths[$key] = @{
                            state = 'unseen'; sha256 = $null; length = $null; entropy = $null
                            literals = @(); stringScan = $null; marker = $null
                        }
                    }
                    [void]$preserve.Add($key)
                    continue
                }
                if ($isAsar) {
                    $entries = Read-AsarEntries $read.Bytes
                    if ($null -eq $entries) {
                        [void]$preserve.Add($key)
                        continue
                    }
                    foreach ($entry in @($entries)) {
                        $entryKey = $key + '\' + ($entry.Name -replace '/', '\')
                        [void]$seen.Add($entryKey)
                        $entryEntropy = Get-ShannonEntropy $entry.Bytes
                        $entryHash = Get-ContentHash $entry.Bytes
                        $prior = $(if ($paths.Contains($entryKey)) { $paths[$entryKey] } else { $null })
                        $class = Invoke-WatchClassify -Name $entry.Name -Bytes $entry.Bytes -Entropy $entryEntropy -Length ([int64]$entry.Bytes.LongLength) -Prior $prior -FirstRootScan:$firstRootScan -AsarEntry:$true -Sha256 $entryHash
                        $paths[$entryKey] = New-ClassifiedRecord $class $entry.Bytes $entryEntropy $entryHash
                        $hitCount += Add-ClassifiedOutcome $pending $class $root.Product $entryKey ([int64]$entry.Bytes.LongLength) $entryEntropy
                        $fileCount++
                    }
                    continue
                }
                [void]$seen.Add($key)
                $prior = $(if ($paths.Contains($key)) { $paths[$key] } else { $null })
                $class = Invoke-WatchClassify -Name $key -Bytes $read.Bytes -Entropy $read.Entropy -Length $read.Length -Prior $prior -FirstRootScan:$firstRootScan -AsarEntry:$false -Sha256 $read.Sha256
                $paths[$key] = New-ClassifiedRecord $class $read.Bytes $read.Entropy $read.Sha256 $read.Length
                $hitCount += Add-ClassifiedOutcome $pending $class $root.Product $key $read.Length $read.Entropy
                $fileCount++
            }
            $stale = @()
            foreach ($existingKey in @($paths.Keys)) {
                $keep = $seen.Contains($existingKey) -or $preserve.Contains($existingKey)
                if (-not $keep) {
                    foreach ($prefix in $preserve) {
                        if ($existingKey.StartsWith($prefix + '\')) { $keep = $true; break }
                    }
                }
                if (-not $keep) { $stale += $existingKey }
            }
            foreach ($existingKey in $stale) { [void]$paths.Remove($existingKey) }
            $storedToken = $null
            $changedAt = $null
            $windowStart = $null
            $previousScan = $null
            if ($null -ne $existing) {
                $existingNames = @($existing.PSObject.Properties.Name)
                if ($existingNames -contains 'versionToken') { $storedToken = [string]$existing.versionToken }
                if ($existingNames -contains 'versionChangedAt' -and $existing.versionChangedAt) {
                    if ($existing.versionChangedAt -is [datetime]) { $changedAt = $existing.versionChangedAt.ToUniversalTime().ToString('o') }
                    else { $changedAt = [datetimeoffset]::Parse([string]$existing.versionChangedAt).UtcDateTime.ToString('o') }
                }
                if ($existingNames -contains 'versionWindowStart' -and $existing.versionWindowStart) {
                    if ($existing.versionWindowStart -is [datetime]) { $windowStart = $existing.versionWindowStart.ToUniversalTime().ToString('o') }
                    else { $windowStart = [datetimeoffset]::Parse([string]$existing.versionWindowStart).UtcDateTime.ToString('o') }
                }
                if ($existingNames -contains 'scannedAt' -and $existing.scannedAt) {
                    if ($existing.scannedAt -is [datetime]) { $previousScan = $existing.scannedAt.ToUniversalTime().ToString('o') }
                    else { $previousScan = [datetimeoffset]::Parse([string]$existing.scannedAt).UtcDateTime.ToString('o') }
                }
            }
            $readFailed = $false
            $token = Get-VersionToken -RootPath $root.Path -IsFile $root.IsFile -VersionHint $root.VersionHint -ReadFailed ([ref]$readFailed)
            $scannedAt = (Get-Date).ToUniversalTime().ToString('o')
            if (-not $readFailed -and -not $firstRootScan -and -not [string]::IsNullOrWhiteSpace($token) -and -not [string]::IsNullOrWhiteSpace($storedToken) -and $token -ne $storedToken) {
                $changedAt = $scannedAt
                $windowStart = $previousScan
            }
            if ($readFailed) { $token = $storedToken }
            $doc = [ordered]@{
                id = $root.Id
                product = $root.Product
                versionToken = $token
                versionChangedAt = $changedAt
                versionWindowStart = $windowStart
                scannedAt = $scannedAt
                rootPath = $root.Path
                rootIsFile = [bool]$root.IsFile
                paths = $paths
            }
            $noted = $true
            try {
                foreach ($note in $pending) { Add-WatchNote -StoreRoot $store -Record $note }
            }
            catch {
                $noted = $false
            }
            if (-not $noted) {
                $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'dropped' }
                continue
            }
            if (-not (Write-BaselineFile -Path $baselinePath -Document $doc -ExpectedIdentity $identity)) {
                $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'dropped' }
                continue
            }
            $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'baselined'; files = @($inventory.Files).Count }
          }
          catch {
            $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'error' }
          }
        }
    }
    finally {
        $lock.Dispose()
    }
    $elevated = $false
    if ($null -eq $ProcessElevated) {
        $current = [Security.Principal.WindowsIdentity]::GetCurrent()
        $elevated = ([Security.Principal.WindowsPrincipal]::new($current)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    else { $elevated = [bool]$ProcessElevated }
    $programs = $ProgramsDirectory
    if ([string]::IsNullOrWhiteSpace($programs)) { $programs = [Environment]::GetFolderPath('Programs') }
    $launcher = $ToastLauncher
    if ($null -eq $launcher) { $launcher = (Get-Item function:Start-DefaultWatchToast).ScriptBlock }
    $watchPaths = @($roots | Where-Object { $_.Status -eq 'resolved' -and -not [string]::IsNullOrWhiteSpace([string]$_.Path) } | ForEach-Object { [string]$_.Path })
    try {
        Invoke-WatchHitToasts -StoreRoot $store -WatchRoots $watchPaths -ProgramsDirectory $programs -Launcher $launcher -Elevated:$elevated
    }
    catch { }
    try {
        Add-WatchNote -StoreRoot $store -Record @{
            type = 'status'
            time = (Get-Date).ToString('o')
            roots = $rows
            counts = @{ files = $fileCount; unresolved = $unresolved; unseen = $unseen; hits = $hitCount }
        }
    }
    catch { }
    return @{ Store = $store; Roots = $roots }
}
