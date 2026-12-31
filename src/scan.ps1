Set-StrictMode -Version Latest

function New-ClassifiedRecord {
    param($Class, [byte[]]$Bytes, [double]$Entropy, [string]$Sha256, [int64]$Length)
    if ($null -eq $Length) {
        if ($null -ne $Bytes) { $Length = [int64]$Bytes.LongLength } else { $Length = [int64]0 }
    }
    elseif ($Length -le 0 -and $null -ne $Bytes) { $Length = [int64]$Bytes.LongLength }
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
    if ($Class.Hit) {
        $Pending.Add(@{
            type = 'hit'
            time = (Get-Date).ToString('o')
            product = $Product
            path = $Path
            bytes = $ByteCount
            entropy = $Entropy
            literals = @($Class.NewLiterals)
        })
        return 1
    }
    if ($Class.Log) {
        $Pending.Add(@{ type = 'log'; time = (Get-Date).ToString('o'); path = $Path })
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
            $paths = New-Object 'System.Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
            if ($null -ne $existing -and $existing.PSObject.Properties.Name -contains 'paths' -and $null -ne $existing.paths) {
                foreach ($prop in $existing.paths.PSObject.Properties) {
                    $vp = $prop.Value.PSObject.Properties
                    $state = ''
                    if ($null -ne $vp['state']) { $state = [string]$vp['state'].Value }
                    $sha = $null
                    if ($null -ne $vp['sha256'] -and -not [string]::IsNullOrWhiteSpace([string]$vp['sha256'].Value)) { $sha = [string]$vp['sha256'].Value }
                    $length = $null
                    if ($null -ne $vp['length'] -and $null -ne $vp['length'].Value) { $length = [int64]$vp['length'].Value }
                    $entropy = $null
                    if ($null -ne $vp['entropy'] -and $null -ne $vp['entropy'].Value) { $entropy = [double]$vp['entropy'].Value }
                    $literals = @()
                    if ($null -ne $vp['literals'] -and $null -ne $vp['literals'].Value) { $literals = @($vp['literals'].Value) }
                    $stringScan = $null
                    if ($null -ne $vp['stringScan'] -and $null -ne $vp['stringScan'].Value) { $stringScan = [string]$vp['stringScan'].Value }
                    $marker = $null
                    if ($null -ne $vp['marker'] -and -not [string]::IsNullOrWhiteSpace([string]$vp['marker'].Value)) { $marker = [string]$vp['marker'].Value }
                    $paths[$prop.Name] = @{ state = $state; sha256 = $sha; length = $length; entropy = $entropy; literals = $literals; stringScan = $stringScan; marker = $marker }
                }
            }
            $seen = New-Object 'System.Collections.Generic.HashSet[string]'
            $preserve = New-Object 'System.Collections.Generic.HashSet[string]'
            $pending = New-Object System.Collections.Generic.List[object]
            $fileList = @($inventory.Files)
            $probes = @()
            if ($fileList.Count -gt 0) {
                $probes = [WatchScanNative]::ProbeFiles($root.Path, [bool]$root.IsFile, [string[]]$fileList, [int64]67108864)
            }
            for ($fileIndex = 0; $fileIndex -lt $fileList.Count; $fileIndex++) {
                $probe = $probes[$fileIndex]
                if ($null -eq $probe) {
                    $key = [WatchScanNative]::KeyFor($root.Path, [bool]$root.IsFile, [string]$fileList[$fileIndex])
                    if (-not $paths.ContainsKey($key)) {
                        $paths[$key] = @{
                            state = 'unseen'; sha256 = $null; length = $null; entropy = $null
                            literals = @(); stringScan = $null; marker = $null
                        }
                    }
                    [void]$preserve.Add($key)
                    continue
                }
                $key = $probe.Key
                if ($probe.IsAsar) {
                    $entries = [WatchScanNative]::ProbeAsar([string]$key, $probe.Bytes, $paths, [bool]$firstRootScan)
                    $probe.Bytes = $null
                    if ($null -eq $entries) {
                        [void]$preserve.Add($key)
                        continue
                    }
                    foreach ($entry in $entries) {
                        [void]$seen.Add($entry.Key)
                        if ($entry.Hit) {
                            $pending.Add(@{
                                type = 'hit'
                                time = (Get-Date).ToString('o')
                                product = $root.Product
                                path = $entry.Key
                                bytes = [int64]$entry.Length
                                entropy = $entry.Entropy
                                literals = @($entry.NewLiterals)
                            })
                            $hitCount++
                        }
                        elseif ($entry.Log) {
                            $pending.Add(@{ type = 'log'; time = (Get-Date).ToString('o'); path = $entry.Key })
                        }
                        $paths[$entry.Key] = @{
                            state = 'baselined'; sha256 = $entry.Sha256; length = [int64]$entry.Length; entropy = [double]$entry.Entropy
                            literals = @($entry.Literals); stringScan = $entry.StringScan; marker = $entry.Marker
                        }
                        $fileCount++
                    }
                    continue
                }
                [void]$seen.Add($key)
                $prior = $null
                if ($paths.ContainsKey($key)) { $prior = $paths[$key] }
                $probeLiterals = $probe.Literals
                $simple = (-not $probe.ExtensionHit) -and ($null -eq $probeLiterals -or $probeLiterals.Length -eq 0) -and -not ($probe.Length -ge 256 -and $probe.Entropy -ge 7.2)
                if ($simple) {
                    $known = $false
                    $already = @()
                    if ($null -ne $prior -and $prior.state -eq 'baselined' -and -not [string]::IsNullOrWhiteSpace([string]$prior.sha256)) {
                        $known = $true
                        if ($prior.ContainsKey('literals') -and $null -ne $prior.literals) { $already = @($prior.literals) }
                    }
                    if (-not $firstRootScan -and $probe.Marker -ne 'excluded' -and $known -and ([string]$prior.sha256 -ne [string]$probe.Sha256)) {
                        $pending.Add(@{ type = 'log'; time = (Get-Date).ToString('o'); path = $key })
                    }
                    $stringScan = $(if ($probe.TextLike) { 'text' } else { 'skipped' })
                    $paths[$key] = @{
                        state = 'baselined'; sha256 = $probe.Sha256; length = [int64]$probe.Length; entropy = [double]$probe.Entropy
                        literals = $already; stringScan = $stringScan; marker = $probe.Marker
                    }
                    $fileCount++
                    continue
                }
                $class = Invoke-WatchClassifyProbe -Probe $probe -Prior $prior -FirstRootScan:$firstRootScan
                $paths[$key] = New-ClassifiedRecord $class $null $probe.Entropy $probe.Sha256 $probe.Length
                $hitCount += Add-ClassifiedOutcome $pending $class $root.Product $key $probe.Length $probe.Entropy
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
