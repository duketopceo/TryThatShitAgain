Set-StrictMode -Version Latest
$script:TestCount = 0

function New-TestStore {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ("caw-" + [guid]::NewGuid().ToString('n'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    return $dir
}

function New-Bytes {
    param([int]$Count, [byte]$Fill)
    $bytes = New-Object byte[] $Count
    for ($i = 0; $i -lt $Count; $i++) { $bytes[$i] = $Fill }
    return $bytes
}

$script:TestCount++
$tree = New-TestStore
$app = Join-Path $tree 'install\app-1.0.0'
New-Item -ItemType Directory -Path $app | Out-Null
[IO.File]::WriteAllBytes((Join-Path $app 'snapshot_blob.bin'), (New-Bytes 64 1))
[IO.File]::WriteAllBytes((Join-Path $app 'v8_context_snapshot.bin'), (New-Bytes 64 2))
$store = New-TestStore
$catalog = @(
    [pscustomobject]@{ Id = 'fixture'; Product = 'Fixture'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $tree 'install') }
)
Invoke-WatchScan -StoreRoot $store -Catalog $catalog -Appx @{} -NpmRoot $store | Out-Null
$notes = @(Get-WatchNotes $store)
Assert-Equal 1 $notes.Count 'first scan writes one status line'
Assert-Equal 'status' $notes[0].type 'first line is status'
Assert-Equal 0 $notes[0].counts.hits 'first scan has zero hits'
$base = Get-Content -LiteralPath (Join-Path $store 'baselines\fixture.json') -Raw
Assert-True ($base -match 'snapshot_blob.bin') 'baseline keeps snapshot key'
$statusJson = $notes[0] | ConvertTo-Json -Compress
Assert-True (-not ($statusJson -match 'sha256')) 'status line has no hash'

$script:TestCount++
$app2 = Join-Path $tree 'install\app-2.0.0'
New-Item -ItemType Directory -Path $app2 | Out-Null
[IO.File]::WriteAllBytes((Join-Path $app2 'snapshot_blob.bin'), (New-Bytes 64 9))
[IO.File]::WriteAllBytes((Join-Path $app2 'v8_context_snapshot.bin'), (New-Bytes 64 8))
Remove-Item -LiteralPath $app -Recurse -Force
Invoke-WatchScan -StoreRoot $store -Catalog $catalog -Appx @{} -NpmRoot $store | Out-Null
$notes2 = @(Get-WatchNotes $store)
Assert-Equal 0 @($notes2 | Where-Object { $_.type -eq 'hit' }).Count 'version copy writes no hit'
$doc = Get-Content -LiteralPath (Join-Path $store 'baselines\fixture.json') -Raw | ConvertFrom-Json
Assert-True ($null -ne $doc.paths.'snapshot_blob.bin') 'version-stripped key remains'

$script:TestCount++
$store3 = New-TestStore
$missing = @(
    [pscustomobject]@{ Id = 'claude-desktop'; Product = 'Claude Desktop'; Class = 'strict'; Kind = 'appx'; AppxName = 'Claude' }
)
Invoke-WatchScan -StoreRoot $store3 -Catalog $missing -Appx @{} -NpmRoot $store3 | Out-Null
Assert-Equal 'unresolved' @(Get-WatchNotes $store3)[0].roots[0].status 'missing package is unresolved'
Assert-True (-not (Test-Path (Join-Path $store3 'baselines\claude-desktop.json'))) 'missing package writes no baseline'

$script:TestCount++
$store4 = New-TestStore
$denied = @(
    [pscustomobject]@{ Id = 'claude-desktop'; Product = 'Claude Desktop'; Class = 'strict'; Kind = 'appx'; AppxName = 'Claude' }
)
Invoke-WatchScan -StoreRoot $store4 -Catalog $denied -Appx @{ Claude = @{ AccessDenied = $true; InstallLocation = 'C:\nope' } } -NpmRoot $store4 | Out-Null
Assert-Equal 'unresolved' @(Get-WatchNotes $store4)[0].roots[0].status 'install location denial is unresolved'
Assert-True (-not (Test-Path (Join-Path $store4 'baselines\claude-desktop.json'))) 'denied install writes no baseline'

$script:TestCount++
$blocked = Join-Path (New-TestStore) 'not-a-directory.bin'
[IO.File]::WriteAllBytes($blocked, (New-Bytes 8 1))
$store5 = New-TestStore
$cat5 = @([pscustomobject]@{ Id = 'blocked'; Product = 'Blocked'; Class = 'strict'; Kind = 'path'; Path = $blocked })
Invoke-WatchScan -StoreRoot $store5 -Catalog $cat5 -Appx @{} -NpmRoot $store5 | Out-Null
$blockedNotes = @(Get-WatchNotes $store5)
Assert-Equal 'unseen' @($blockedNotes[0].roots)[0].status 'a root whose listing fails stays unseen'
Assert-True (-not (Test-Path (Join-Path $store5 'baselines\blocked.json'))) 'failed listing writes no empty baseline'

$script:TestCount++
$shareTree = New-TestStore
$shareFile = Join-Path $shareTree 'snapshot_blob.bin'
[IO.File]::WriteAllBytes($shareFile, (New-Bytes 32 4))
$store6 = New-TestStore
$cat6 = @([pscustomobject]@{ Id = 'share'; Product = 'Share'; Class = 'strict'; Kind = 'path'; Path = $shareTree })
Invoke-WatchScan -StoreRoot $store6 -Catalog $cat6 -Appx @{} -NpmRoot $store6 | Out-Null
$before = Get-Content -LiteralPath (Join-Path $store6 'baselines\share.json') -Raw
$held = [IO.File]::Open($shareFile, 'Open', 'Read', 'None')
try {
    Invoke-WatchScan -StoreRoot $store6 -Catalog $cat6 -Appx @{} -NpmRoot $store6 | Out-Null
}
finally { $held.Dispose() }
$after = Get-Content -LiteralPath (Join-Path $store6 'baselines\share.json') -Raw | ConvertFrom-Json
Assert-Equal 'baselined' $after.paths.'snapshot_blob.bin'.state 'locked file keeps prior state'
Assert-True ($before -match $after.paths.'snapshot_blob.bin'.sha256) 'locked file keeps prior hash'

$script:TestCount++
$grok = New-TestStore
New-Item -ItemType Directory -Path (Join-Path $grok 'bin') | Out-Null
New-Item -ItemType Directory -Path (Join-Path $grok 'session') | Out-Null
[IO.File]::WriteAllBytes((Join-Path $grok 'bin\agent.exe'), (New-Bytes 16 3))
[IO.File]::WriteAllBytes((Join-Path $grok 'session\cache.bin'), (New-Bytes 400 7))
$store7 = New-TestStore
$cat7 = @(
    [pscustomobject]@{ Id = 'grok-terminal'; Product = 'Grok Build'; RootName = 'terminal'; Class = 'strict'; Kind = 'path'; Path = (Join-Path $grok 'bin') }
    [pscustomobject]@{ Id = 'grok-other'; Product = 'Grok Build'; RootName = 'other'; Class = 'quiet'; Kind = 'path'; Path = $grok }
)
Invoke-WatchScan -StoreRoot $store7 -Catalog $cat7 -Appx @{} -NpmRoot $store7 | Out-Null
$term = Get-Content -LiteralPath (Join-Path $store7 'baselines\grok-terminal.json') -Raw
Assert-True ($term -match 'agent.exe') 'terminal root records its executable'
Assert-True (-not ($term -match 'cache\.bin')) 'quiet tree is not a baseline entry'
Assert-True (-not (Test-Path (Join-Path $store7 'baselines\grok-other.json'))) 'quiet root has no baseline file'

$script:TestCount++
$store8 = New-TestStore
$heldLock = Open-ScanLock $store8
try {
    $beforeNotes = @(Get-WatchNotes $store8).Count
    $result = Invoke-WatchScan -StoreRoot $store8 -Catalog $catalog -Appx @{} -NpmRoot $store8
    Assert-True ($result.Locked) 'second scan exits while the lock is held'
    Assert-Equal $beforeNotes @(Get-WatchNotes $store8).Count 'locked scan writes nothing'
}
finally { $heldLock.Dispose() }

$script:TestCount++
$cursor = New-TestStore
$inside = Join-Path $cursor 'coding-app-watch'
$cat9 = @([pscustomobject]@{ Id = 'grok-editor'; Product = 'Grok Build'; RootName = 'editor'; Class = 'strict'; Kind = 'path'; Path = $cursor })
Invoke-WatchScan -StoreRoot $inside -Catalog $cat9 -Appx @{} -NpmRoot $inside | Out-Null
$refuse = @(Get-WatchNotes $inside)
Assert-Equal 'store-overlaps-watch-root' $refuse[0].refused 'store inside a watch root refuses startup'

$script:TestCount++
$code = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $code 'claude.exe'), (New-Bytes 32 5))
[IO.File]::WriteAllBytes((Join-Path $code 'other.exe'), (New-Bytes 32 6))
$store10 = New-TestStore
$cat10 = @([pscustomobject]@{ Id = 'claude-code'; Product = 'Claude Code'; Class = 'strict'; Kind = 'file'; Path = (Join-Path $code 'claude.exe') })
Invoke-WatchScan -StoreRoot $store10 -Catalog $cat10 -Appx @{} -NpmRoot $store10 | Out-Null
$claudeBase = Get-Content -LiteralPath (Join-Path $store10 'baselines\claude-code.json') -Raw
Assert-True ($claudeBase -match 'claude.exe') 'claude.exe is the root'
Assert-True (-not ($claudeBase -match 'other\.exe')) 'unrelated executable is outside the root'

$script:TestCount++
$npm = New-TestStore
$launcher = Join-Path $npm 'droid'
Set-Content -LiteralPath $launcher -Value "echo only" -Encoding ascii
Set-Content -LiteralPath (Join-Path $npm 'droid.cmd') -Value "@echo off`r`n`"$launcher`"" -Encoding ascii
$store11 = New-TestStore
$cat11 = @([pscustomobject]@{ Id = 'droid'; Product = 'Factory Droid'; Class = 'strict'; Kind = 'npm-launcher'; Shims = @('droid') })
Invoke-WatchScan -StoreRoot $store11 -Catalog $cat11 -Appx @{} -NpmRoot $npm | Out-Null
Assert-Equal 'unresolved' @(Get-WatchNotes $store11)[0].roots[0].status 'launcher without a platform executable is unresolved'
Assert-True (-not (Test-Path (Join-Path $store11 'baselines\droid.json'))) 'absent platform executable writes no baseline'

$script:TestCount++
$product = New-TestStore
$exe = Join-Path $product 'opencode.exe'
[IO.File]::WriteAllBytes($exe, (New-Bytes 32 3))
$npm2 = New-TestStore
Set-Content -LiteralPath (Join-Path $npm2 'opencode.cmd') -Value "@echo off`r`n`"$exe`"" -Encoding ascii
Set-Content -LiteralPath (Join-Path $npm2 'opencode2.cmd') -Value "@echo off`r`n`"$exe`"" -Encoding ascii
$store12 = New-TestStore
$cat12 = @([pscustomobject]@{ Id = 'opencode-cli'; Product = 'OpenCode CLI'; Class = 'strict'; Kind = 'npm'; Shims = @('opencode', 'opencode2') })
Invoke-WatchScan -StoreRoot $store12 -Catalog $cat12 -Appx @{} -NpmRoot $npm2 | Out-Null
$openBase = Get-Content -LiteralPath (Join-Path $store12 'baselines\opencode-cli.json') -Raw | ConvertFrom-Json
Assert-Equal 1 @($openBase.paths.PSObject.Properties).Count 'two shims with one target are one root'
