Set-StrictMode -Version Latest

function Invoke-WatchScan {
    param(
        [string]$StoreRoot,
        $Catalog,
        [hashtable]$Appx,
        [string]$NpmRoot,
        [hashtable]$PathOverrides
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
    try {
        $rows = @()
        $unresolved = 0
        $unseen = 0
        $fileCount = 0
        foreach ($root in $roots) {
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
            $paths = [ordered]@{}
            if ($null -ne $existing -and $existing.PSObject.Properties.Name -contains 'paths') {
                foreach ($prop in $existing.paths.PSObject.Properties) {
                    $paths[$prop.Name] = @{
                        state = [string]$prop.Value.state
                        sha256 = [string]$prop.Value.sha256
                        length = [int64]$prop.Value.length
                        entropy = [double]$prop.Value.entropy
                    }
                }
            }
            foreach ($file in @($inventory.Files)) {
                $key = ConvertTo-BaselineKey -RootPath $root.Path -FilePath $file -RootIsFile $root.IsFile
                $read = Read-SharedBytes $file
                if (-not $read.Ok) {
                    if (-not $paths.Contains($key)) {
                        $paths[$key] = @{ state = 'unseen'; sha256 = $null; length = $null; entropy = $null }
                    }
                    continue
                }
                $prior = $null
                if ($paths.Contains($key)) { $prior = $paths[$key] }
                $record = @{
                    state = 'baselined'
                    sha256 = $read.Sha256
                    length = $read.Length
                    entropy = $read.Entropy
                }
                if ($null -eq $prior -or $prior.state -eq 'unseen' -or [string]::IsNullOrWhiteSpace([string]$prior.sha256)) {
                    $paths[$key] = $record
                }
                else {
                    $paths[$key] = $record
                }
                $fileCount++
            }
            $doc = [ordered]@{
                id = $root.Id
                product = $root.Product
                versionToken = (Get-VersionToken -RootPath $root.Path -IsFile $root.IsFile -VersionHint $root.VersionHint)
                paths = $paths
            }
            if (-not (Write-BaselineFile -Path $baselinePath -Document $doc -ExpectedIdentity $identity)) {
                $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'dropped' }
                continue
            }
            $rows += @{ id = $root.Id; product = $root.Product; root = $root.RootName; status = 'baselined'; files = @($inventory.Files).Count }
        }
        Add-WatchNote -StoreRoot $store -Record @{
            type = 'status'
            time = (Get-Date).ToString('o')
            roots = $rows
            counts = @{ files = $fileCount; unresolved = $unresolved; unseen = $unseen; hits = 0 }
        }
        return @{ Store = $store; Roots = $roots }
    }
    finally {
        $lock.Dispose()
    }
}
