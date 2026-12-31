Set-StrictMode -Version Latest

function New-RawAsarBytes {
    param([string]$Json, [byte[]]$Blob = @())
    $jsonBytes = [Text.Encoding]::UTF8.GetBytes($Json)
    $pad = (4 - ($jsonBytes.Length % 4)) % 4
    $payload = 4 + $jsonBytes.Length + $pad
    $headerLen = 4 + $payload
    $stream = New-Object IO.MemoryStream
    $writer = New-Object IO.BinaryWriter $stream
    $writer.Write([uint32]4)
    $writer.Write([uint32]$headerLen)
    $writer.Write([uint32]$payload)
    $writer.Write([uint32]$jsonBytes.Length)
    $writer.Write($jsonBytes)
    for ($i = 0; $i -lt $pad; $i++) { $writer.Write([byte]0) }
    if ($Blob.Length -gt 0) { $writer.Write($Blob) }
    $writer.Flush()
    return $stream.ToArray()
}

$script:TestCount++
$mixedJson = '{"files":{"a.bin":{"size":4,"unpacked":true},"b.lnk":{"link":"c.txt"},"c.txt":{"size":5,"offset":"0"}}}'
$mixed = @(Read-AsarEntries (New-RawAsarBytes -Json $mixedJson -Blob ([Text.Encoding]::ASCII.GetBytes('hello'))))
Assert-Equal 1 $mixed.Count 'unpacked and link entries are skipped'
Assert-Equal 'c.txt' $mixed[0].Name 'the packed entry beside them is read'
Assert-Equal 'hello' ([Text.Encoding]::ASCII.GetString($mixed[0].Bytes)) 'the packed entry keeps its bytes'

$script:TestCount++
$truncated = [byte[]](0, 0, 0, 0, 255, 255, 255, 255, 1, 2, 3, 4, 5, 6, 7, 8)
Assert-True ($null -eq (Read-AsarEntries $truncated)) 'a bogus header length returns null'
$badJson = New-RawAsarBytes -Json 'not json'
Assert-True ($null -eq (Read-AsarEntries $badJson)) 'a corrupt header returns null'
$outOfRange = New-RawAsarBytes -Json '{"files":{"x.bin":{"size":99,"offset":"0"}}}' -Blob ([Text.Encoding]::ASCII.GetBytes('short'))
Assert-True ($null -eq (Read-AsarEntries $outOfRange)) 'an entry past the end of the file returns null'

$script:TestCount++
$asarRoot2 = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $asarRoot2 'app.asar'), $truncated)
$asarStore2 = New-TestStore
Invoke-PathScan $asarStore2 $asarRoot2 'asar' 'Asar'
[IO.File]::WriteAllBytes((Join-Path $asarRoot2 'low.wasm'), (New-Bytes 32 0))
Invoke-PathScan $asarStore2 $asarRoot2 'asar' 'Asar'
$asarDoc = Get-Content -LiteralPath (Join-Path $asarStore2 'baselines\asar.json') -Raw | ConvertFrom-Json
$asarNames = @($asarDoc.paths.PSObject.Properties | ForEach-Object { $_.Name })
Assert-True ($asarNames -contains 'low.wasm') 'a malformed asar does not abort its root'
Assert-Equal 1 @((Get-WatchNotes $asarStore2) | Where-Object { $_.type -eq 'hit' -and [string]$_.path -eq 'low.wasm' }).Count 'the hit next to a bad asar is still recorded'

$script:TestCount++
$droppedRoot = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $droppedRoot 'keep.txt'), (New-Bytes 4 1))
$droppedStore = New-TestStore
Invoke-PathScan $droppedStore $droppedRoot 'dropped' 'Dropped'
$droppedBaseline = Join-Path $droppedStore 'baselines\dropped.json'
[IO.File]::WriteAllBytes((Join-Path $droppedRoot 'low.wasm'), (New-Bytes 32 0))
$busyHandle = [IO.File]::Open((Join-Path $droppedStore 'alerts\alerts.jsonl'), 'Open', 'ReadWrite', 'None')
try { Invoke-PathScan $droppedStore $droppedRoot 'dropped' 'Dropped' }
finally { $busyHandle.Dispose() }
$droppedDoc = Get-Content -LiteralPath $droppedBaseline -Raw | ConvertFrom-Json
$droppedNames = @($droppedDoc.paths.PSObject.Properties | ForEach-Object { $_.Name })
Assert-True ($droppedNames -notcontains 'low.wasm') 'a note write failure leaves the baseline unpublished'
Invoke-PathScan $droppedStore $droppedRoot 'dropped' 'Dropped'
$droppedDoc2 = Get-Content -LiteralPath $droppedBaseline -Raw | ConvertFrom-Json
$droppedNames2 = @($droppedDoc2.paths.PSObject.Properties | ForEach-Object { $_.Name })
Assert-True ($droppedNames2 -contains 'low.wasm') 'the next scan notes the hit and publishes the baseline'

$script:TestCount++
$staleRoot = New-TestStore
$staleStore = New-TestStore
$payload = Join-Path $staleRoot 'payload.dll'
[IO.File]::WriteAllBytes($payload, (New-Bytes 16 1))
Invoke-PathScan $staleStore $staleRoot 'stale' 'Stale'
$staleDoc = Get-Content -LiteralPath (Join-Path $staleStore 'baselines\stale.json') -Raw | ConvertFrom-Json
$staleNames = @($staleDoc.paths.PSObject.Properties | ForEach-Object { $_.Name })
Assert-True ($staleNames -contains 'payload.dll') 'the first scan baselines payload.dll'
Remove-Item -LiteralPath $payload -Force
Invoke-PathScan $staleStore $staleRoot 'stale' 'Stale'
$staleDoc2 = Get-Content -LiteralPath (Join-Path $staleStore 'baselines\stale.json') -Raw | ConvertFrom-Json
$staleNames2 = @($staleDoc2.paths.PSObject.Properties | ForEach-Object { $_.Name })
Assert-True ($staleNames2 -notcontains 'payload.dll') 'a removed payload drops from the baseline'
[IO.File]::WriteAllBytes($payload, (New-Bytes 16 1))
Invoke-PathScan $staleStore $staleRoot 'stale' 'Stale'
$staleHits = @((Get-WatchNotes $staleStore) | Where-Object { $_.type -eq 'hit' -and [string]$_.path -eq 'payload.dll' })
Assert-Equal 1 $staleHits.Count 'a re-added payload hits once'

$script:TestCount++
$corruptStore = New-TestStore
$corruptRoot = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $corruptRoot 'keep.txt'), (New-Bytes 4 1))
Invoke-PathScan $corruptStore $corruptRoot 'corrupt' 'Corrupt'
[IO.File]::AppendAllText((Join-Path $corruptStore 'alerts\alerts.jsonl'), "{not json`n")
[IO.File]::WriteAllBytes((Join-Path $corruptRoot 'fresh.dll'), (New-Bytes 16 2))
Invoke-PathScan $corruptStore $corruptRoot 'corrupt' 'Corrupt'
$corruptHits = @((Get-WatchNotes $corruptStore) | Where-Object { $_.type -eq 'hit' -and [string]$_.path -eq 'fresh.dll' })
Assert-Equal 1 $corruptHits.Count 'a corrupt note line does not fail the next scan'

$script:TestCount++
$notimeStore = New-TestStore
$notimeRoot = New-TestStore
$notimePrograms = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $notimeRoot 'keep.txt'), (New-Bytes 4 1))
$script:NoTimeCalls = 0
$notimeLauncher = { param($Note) $script:NoTimeCalls++; return 0 }
$notimeCatalog = @([pscustomobject]@{ Id = 'fixture'; Product = 'Fixture'; RootName = 'fixture'; Class = 'strict'; Kind = 'path'; Path = $notimeRoot })
Invoke-WatchScan -StoreRoot $notimeStore -Catalog $notimeCatalog -Appx @{} -NpmRoot $notimeStore -ToastLauncher $notimeLauncher -ProgramsDirectory $notimePrograms -ProcessElevated $false | Out-Null
Add-WatchNote -StoreRoot $notimeStore -Record @{ type = 'hit'; product = 'Fixture'; path = 'no-time.dll' }
Invoke-WatchScan -StoreRoot $notimeStore -Catalog $notimeCatalog -Appx @{} -NpmRoot $notimeStore -ToastLauncher $notimeLauncher -ProgramsDirectory $notimePrograms -ProcessElevated $false | Out-Null
Assert-Equal 1 $script:NoTimeCalls 'a collector hit without a time still toasts once'
Invoke-WatchScan -StoreRoot $notimeStore -Catalog $notimeCatalog -Appx @{} -NpmRoot $notimeStore -ToastLauncher $notimeLauncher -ProgramsDirectory $notimePrograms -ProcessElevated $false | Out-Null
Assert-Equal 1 $script:NoTimeCalls 'that collector hit is not toasted twice'

$script:TestCount++
$npmRoot = New-TestStore
$openDir = Join-Path $npmRoot 'node_modules\opencode-ai\bin'
New-Item -ItemType Directory -Path $openDir -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $openDir 'opencode.exe'), 'x')
$openShim = 'SET "_prog=node"' + "`n" + '"%_prog%" "%dp0%\node_modules\opencode-ai\bin\opencode.exe" %*'
[IO.File]::WriteAllText((Join-Path $npmRoot 'opencode.cmd'), $openShim)
$droidBin = Join-Path $npmRoot 'node_modules\@factory\cli\bin'
New-Item -ItemType Directory -Path $droidBin -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $droidBin 'droid.js'), 'console.log(1)')
$platformBin = Join-Path $npmRoot 'node_modules\@factory\cli-win32-x64\bin'
New-Item -ItemType Directory -Path $platformBin -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $platformBin 'droid.exe'), 'x')
$droidShim = 'SET "_prog=%dp0%\node.exe"' + "`n" + 'IF EXIST "%dp0%\node.exe" (SET "_prog=%dp0%\node.exe")' + "`n" + '"%_prog%" "%dp0%\node_modules\@factory\cli\bin\droid.js" %*'
[IO.File]::WriteAllText((Join-Path $npmRoot 'droid.cmd'), $droidShim)
$npmCatalog = @(
    [pscustomobject]@{ Id = 'opencode-cli'; Product = 'OpenCode CLI'; Class = 'strict'; Kind = 'npm'; Shims = @('opencode') },
    [pscustomobject]@{ Id = 'droid'; Product = 'Factory Droid'; Class = 'strict'; Kind = 'npm-launcher'; Shims = @('droid') }
)
$npmResolved = @(Resolve-WatchCatalog -Catalog $npmCatalog -Appx @{} -NpmRoot $npmRoot)
Assert-Equal 'resolved' ([string]$npmResolved[0].Status) 'an npm shim resolves with dp0 expanded'
Assert-True ([string]$npmResolved[0].Path -match 'opencode-ai\\bin$') 'the npm root is the package binary folder'
Assert-Equal 'resolved' ([string]$npmResolved[1].Status) 'an npm launcher resolves its platform exe'
Assert-True ([string]$npmResolved[1].Path -match 'cli-win32-x64\\bin$') 'the launcher root is the platform binary folder'

$script:TestCount++
$parseStore = New-CollectorStore
Write-CollectorBaseline $parseStore 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
[IO.File]::WriteAllText((Join-Path $parseStore 'baselines\broken.json'), '{not json')
$script:ParseDropped = $false
Invoke-CollectorCase $parseStore @($fixture) $script:QuietCover @{ Success = $true; Failure = $false } $true 100 { $script:ParseDropped = $true }
Assert-True $script:ParseDropped 'the privilege drop runs with a broken baseline file'
$parseNotes = @(Get-Content -LiteralPath (Join-Path $parseStore 'alerts\alerts.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Equal 1 @($parseNotes | Where-Object { $_.type -eq 'hit' }).Count 'the valid baseline still yields a hit'

$script:TestCount++
$sixStore = New-CollectorStore
Write-CollectorBaseline $sixStore 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$sixCover = @{ 'C:\apps\claude.exe' = @{ Days = 6; PriorQuery = $false; Gap = $false } }
Invoke-CollectorCase $sixStore @($fixture) $sixCover @{ Success = $true; Failure = $false } $true 100 { }
$sixNote = Join-Path $sixStore 'alerts\alerts.jsonl'
$sixText = $(if (Test-Path -LiteralPath $sixNote) { [IO.File]::ReadAllText($sixNote) } else { '' })
Assert-True (-not ($sixText -match '"hit"')) 'coverage under seven days writes no hit'

$script:TestCount++
$heldStore = New-CollectorStore
Write-CollectorBaseline $heldStore 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$heldNote = Join-Path $heldStore 'alerts\alerts.jsonl'
[IO.File]::WriteAllText($heldNote, '')
$heldHandle = [IO.File]::Open($heldNote, 'Open', 'ReadWrite', 'None')
$heldThrew = $false
try { Invoke-CollectorCase $heldStore @($fixture) $script:QuietCover @{ Success = $true; Failure = $false } $true 100 { } }
catch { $heldThrew = $true }
finally { $heldHandle.Dispose() }
Assert-True $heldThrew 'a locked note file fails the collector run'

$script:TestCount++
Initialize-WatchCollectorNative
$privInstance = New-Object WatchTokenPrivileges
$privSize = [Runtime.InteropServices.Marshal]::SizeOf($privInstance)
Assert-Equal 16 $privSize 'the token privileges struct is packed to 16 bytes'

$script:TestCount++
$pkgRoot = New-TestStore
$pkgResources = Join-Path $pkgRoot 'resources\app'
New-Item -ItemType Directory -Path $pkgResources -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $pkgResources 'package.json'), '{"version":"1.0.0"}')
$pkgStore = New-TestStore
Invoke-PathScan $pkgStore $pkgRoot 'pkg' 'Pkg'
$pkgBase = Join-Path $pkgStore 'baselines\pkg.json'
$pkgFirst = Get-Content -LiteralPath $pkgBase -Raw | ConvertFrom-Json
Assert-Equal '1.0.0' ([string]$pkgFirst.versionToken) 'a directory root reads package.json version'
Assert-True ([string]::IsNullOrWhiteSpace([string]$pkgFirst.versionChangedAt)) 'the first package version opens no window'
[IO.File]::WriteAllText((Join-Path $pkgResources 'package.json'), '{broken json')
Invoke-PathScan $pkgStore $pkgRoot 'pkg' 'Pkg'
$pkgCorrupt = Get-Content -LiteralPath $pkgBase -Raw | ConvertFrom-Json
Assert-Equal '1.0.0' ([string]$pkgCorrupt.versionToken) 'a corrupt package.json keeps the old token'
Assert-True ([string]::IsNullOrWhiteSpace([string]$pkgCorrupt.versionChangedAt)) 'a corrupt package.json opens no window'
[IO.File]::WriteAllText((Join-Path $pkgResources 'package.json'), '{"version":"2.0.0"}')
Start-Sleep -Milliseconds 30
Invoke-PathScan $pkgStore $pkgRoot 'pkg' 'Pkg'
$pkgSecond = Get-Content -LiteralPath $pkgBase -Raw | ConvertFrom-Json
Assert-Equal '2.0.0' ([string]$pkgSecond.versionToken) 'a version bump replaces the token'
Assert-True (-not [string]::IsNullOrWhiteSpace([string]$pkgSecond.versionChangedAt)) 'a version bump opens the window'
$pkgPrev = ([datetimeoffset]::Parse([string]$pkgCorrupt.scannedAt)).UtcDateTime.ToString('o')
$pkgWin = ([datetimeoffset]::Parse([string]$pkgSecond.versionWindowStart)).UtcDateTime.ToString('o')
Assert-Equal $pkgPrev $pkgWin 'the window starts at the previous scan'
$pkgBumpAt = ([datetimeoffset]::Parse([string]$pkgSecond.versionChangedAt)).UtcDateTime.ToString('o')
[IO.File]::WriteAllText((Join-Path $pkgResources 'package.json'), '{broken json')
Invoke-PathScan $pkgStore $pkgRoot 'pkg' 'Pkg'
$pkgThird = Get-Content -LiteralPath $pkgBase -Raw | ConvertFrom-Json
Assert-Equal '2.0.0' ([string]$pkgThird.versionToken) 'a corrupt package.json after a bump keeps the new token'
Assert-Equal $pkgBumpAt ([datetimeoffset]::Parse([string]$pkgThird.versionChangedAt)).UtcDateTime.ToString('o') 'a corrupt package.json keeps the earlier change time'

$script:TestCount++
$leafParent = New-TestStore
$leafOne = Join-Path $leafParent 'app-1.2.3'
New-Item -ItemType Directory -Path $leafOne -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $leafOne 'keep.txt'), 'x')
$leafStore = New-TestStore
Invoke-PathScan $leafStore $leafOne 'leaf' 'Leaf'
$leafBase = Join-Path $leafStore 'baselines\leaf.json'
$leafFirst = Get-Content -LiteralPath $leafBase -Raw | ConvertFrom-Json
Assert-Equal 'app-1.2.3' ([string]$leafFirst.versionToken) 'an app-* leaf is the version token'
$leafTwo = Join-Path $leafParent 'app-4.5.6'
New-Item -ItemType Directory -Path $leafTwo -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $leafTwo 'keep.txt'), 'x')
Invoke-PathScan $leafStore $leafTwo 'leaf' 'Leaf'
$leafSecond = Get-Content -LiteralPath $leafBase -Raw | ConvertFrom-Json
Assert-Equal 'app-4.5.6' ([string]$leafSecond.versionToken) 'a renamed app-* leaf changes the token'
Assert-True (-not [string]::IsNullOrWhiteSpace([string]$leafSecond.versionChangedAt)) 'a renamed app-* leaf opens the window'

$script:TestCount++
$appxDir = New-TestStore
[IO.File]::WriteAllText((Join-Path $appxDir 'keep.txt'), 'x')
$appxStore = New-TestStore
$appxCatalog = @([pscustomobject]@{ Id = 'appx-fixture'; Product = 'AppxFixture'; Class = 'strict'; Kind = 'appx'; AppxName = 'ClaudeFixture' })
$appxOne = @{ ClaudeFixture = @{ InstallLocation = $appxDir; Version = '19.1.0.0' } }
Invoke-WatchScan -StoreRoot $appxStore -Catalog $appxCatalog -Appx $appxOne -NpmRoot $appxStore -ToastLauncher { param($Note) return 0 } -ProgramsDirectory $appxStore -ProcessElevated $false | Out-Null
$appxBase = Join-Path $appxStore 'baselines\appx-fixture.json'
$appxFirst = Get-Content -LiteralPath $appxBase -Raw | ConvertFrom-Json
Assert-Equal '19.1.0.0' ([string]$appxFirst.versionToken) 'an Appx package uses its Version as the token'
$appxTwo = @{ ClaudeFixture = @{ InstallLocation = $appxDir; Version = '20.3155.1.0' } }
Invoke-WatchScan -StoreRoot $appxStore -Catalog $appxCatalog -Appx $appxTwo -NpmRoot $appxStore -ToastLauncher { param($Note) return 0 } -ProgramsDirectory $appxStore -ProcessElevated $false | Out-Null
$appxSecond = Get-Content -LiteralPath $appxBase -Raw | ConvertFrom-Json
Assert-Equal '20.3155.1.0' ([string]$appxSecond.versionToken) 'a new Appx version replaces the token'
Assert-True (-not [string]::IsNullOrWhiteSpace([string]$appxSecond.versionChangedAt)) 'a new Appx version opens the window'
