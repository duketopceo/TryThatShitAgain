Set-StrictMode -Version Latest

$script:TestCount++
$four = [byte[]]@(0, 1, 2, 3)
Assert-Equal 2.0 ([Math]::Round((Get-ShannonEntropy $four), 6)) 'entropy of four distinct bytes is two bits'

$script:TestCount++
$flat = New-Bytes 512 7
Assert-Equal 0.0 (Get-ShannonEntropy $flat) 'entropy of one repeated byte is zero'

$script:TestCount++
$textBytes = [Text.Encoding]::UTF8.GetBytes("plain text`r`n")
Assert-True ([WatchScanNative]::IsText($textBytes)) 'ascii text passes the text check'
Assert-True (-not [WatchScanNative]::IsText([byte[]]@(65, 0, 66))) 'a null byte fails the text check'
Assert-True (-not [WatchScanNative]::IsText([byte[]]@(65, 200, 66))) 'a high byte fails the text check'

$script:TestCount++
$tree = New-TestStore
$big = Join-Path $tree 'payload.bin'
$bytes = New-Object byte[] 4096
for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [byte]($i % 251) }
[IO.File]::WriteAllBytes($big, $bytes)
$full = Read-SharedBytes $big
$streamed = Read-SharedBytes $big -CapBytes 16
Assert-True ($full.Ok -and $streamed.Ok) 'full and streamed reads both succeed'
Assert-Equal $full.Sha256 $streamed.Sha256 'streamed hash matches the full hash'
Assert-Equal ([Math]::Round($full.Entropy, 9)) ([Math]::Round($streamed.Entropy, 9)) 'streamed entropy matches the full entropy'
Assert-Equal ([int64]4096) $streamed.Length 'streamed length is the real file length'
Assert-Equal 4 $streamed.Bytes.Length 'streamed read keeps only the head bytes'
Assert-True ($streamed.Truncated) 'streamed read is marked truncated'
Assert-True (-not $full.Truncated) 'full read is not marked truncated'

$script:TestCount++
$codec = Get-ContentHash $bytes
Assert-Equal $full.Sha256 $codec 'content hash agrees with the file hash'

$script:TestCount++
$class = Invoke-WatchClassify -Name 'payload.bin' -Bytes $streamed.Bytes -Entropy $streamed.Entropy -Length $streamed.Length -Prior $null -FirstRootScan:$false -AsarEntry:$false -Sha256 $streamed.Sha256
$record = New-ClassifiedRecord $class $streamed.Bytes $streamed.Entropy $streamed.Sha256 $streamed.Length
Assert-Equal ([int64]4096) $record.length 'a truncated record keeps the real length'
Assert-Equal $streamed.Sha256 $record.sha256 'a truncated record keeps the real hash'

$script:TestCount++
$comments = @'
. C:\Users\kimba\Documents\GitHub\coding-app-watch\src\collector.ps1
Initialize-WatchCollectorNative
$d = Join-Path $env:TEMP ("caw-dbg-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path (Join-Path $d 'alerts') -Force | Out-Null
$p = Join-Path $d 'alerts\alerts.jsonl'
$h = Open-WatchNoteHandle $p
"handle=" + ($h -ne [IntPtr]::Zero)
[WatchCollectorNative]::Close($h)
$real = Join-Path $d 'real'
New-Item -ItemType Directory -Path $real | Out-Null
$link = Join-Path $d 'link'
New-Item -ItemType Junction -Path $link -Target $real | Out-Null
$j = Open-WatchNoteHandle (Join-Path $link 'alerts.jsonl')
"junction=" + ($j -eq [IntPtr]::Zero)
'@
$probe = Join-Path $tree 'probe.ps1'
Set-Content -LiteralPath $probe -Value $comments -Encoding utf8
$result = & pwsh -NoProfile -File $probe
Assert-True (@($result) -contains 'handle=True') 'a normal note path opens for append'
Assert-True (@($result) -contains 'junction=True') 'a junction in the note path fails closed'

$script:TestCount++
$keyTree = New-TestStore
$assets = Join-Path $keyTree 'assets'
New-Item -ItemType Directory -Path $assets | Out-Null
[IO.File]::WriteAllText((Join-Path $assets 'app-initial-AAA.js'), 'one')
[IO.File]::WriteAllText((Join-Path $assets 'app-initial-BBB.js'), 'two')
$keyStore = New-TestStore
$keyCatalog = @([pscustomobject]@{ Id = 'keys'; Product = 'Keys'; Class = 'strict'; Kind = 'path'; Path = $keyTree })
Invoke-WatchScan -StoreRoot $keyStore -Catalog $keyCatalog -Appx @{} -NpmRoot $keyStore | Out-Null
$keyDoc = Get-Content -LiteralPath (Join-Path $keyStore 'baselines\keys.json') -Raw | ConvertFrom-Json
$keyNames = @($keyDoc.paths.PSObject.Properties.Name)
Assert-Equal 2 $keyNames.Count 'two app- files keep two keys'
Assert-True ($keyNames -contains 'assets\app-initial-AAA.js' -and $keyNames -contains 'assets\app-initial-BBB.js') 'a file name starting with app- is not stripped'
Invoke-WatchScan -StoreRoot $keyStore -Catalog $keyCatalog -Appx @{} -NpmRoot $keyStore | Out-Null
$keyNotes = @(Get-WatchNotes $keyStore)
Assert-Equal 0 @($keyNotes | Where-Object { $_.type -eq 'log' }).Count 'an unchanged rescan writes no log note'

$script:TestCount++
$nativeRoot = New-TestStore
$nativeApp = Join-Path $nativeRoot 'app-1.2.3\resources'
New-Item -ItemType Directory -Path $nativeApp -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $nativeApp 'app-initial-AAA.js'), 'one')
[IO.File]::WriteAllText((Join-Path $nativeRoot 'app-1.2.3\loader.js'), 'two')
[IO.File]::WriteAllText((Join-Path $nativeRoot 'plain.txt'), 'three')
Initialize-WatchScanNative
$inv = Get-Inventory -RootPath $nativeRoot -IsFile $false
$walked = @(Get-ChildItem -LiteralPath $nativeRoot -Recurse -File | ForEach-Object { $_.FullName })
Assert-Equal $walked.Count @($inv.Files).Count 'native inventory lists the same files as a recursive walk'
$keysMatch = $true
foreach ($f in @($inv.Files)) {
    if ([WatchScanNative]::KeyFor($nativeRoot, $false, $f) -ne (ConvertTo-BaselineKey -RootPath $nativeRoot -FilePath $f -RootIsFile $false)) { $keysMatch = $false }
}
Assert-True $keysMatch 'native key matches ConvertTo-BaselineKey'
$junctionTarget = New-TestStore
[IO.File]::WriteAllText((Join-Path $junctionTarget 'hidden.txt'), 'four')
New-Item -ItemType Junction -Path (Join-Path $nativeRoot 'link') -Target $junctionTarget | Out-Null
$inv2 = Get-Inventory -RootPath $nativeRoot -IsFile $false
Assert-Equal $walked.Count @($inv2.Files).Count 'native inventory skips junctions'

$script:TestCount++
$probeRoot = New-TestStore
[IO.File]::WriteAllText((Join-Path $probeRoot 'loader.js'), "const a = 'wasm'; const b = 'Win32_BIOS';")
[IO.File]::WriteAllBytes((Join-Path $probeRoot 'zeros.bin'), (New-Bytes 32 0))
$probeNoise = New-Object byte[] 4096
for ($i = 0; $i -lt $probeNoise.Length; $i++) { $probeNoise[$i] = [byte](($i * 73 + 19) % 256) }
[IO.File]::WriteAllBytes((Join-Path $probeRoot 'noise.bin'), $probeNoise)
[IO.File]::WriteAllBytes((Join-Path $probeRoot 'icon.png'), [byte[]](1, 2, 3, 4))
[IO.File]::WriteAllBytes((Join-Path $probeRoot 'bad.js'), [byte[]](65, 200, 66))
[IO.File]::WriteAllText((Join-Path $probeRoot 'plain.txt'), 'nothing here')
$probeMatch = $true
foreach ($name in @('loader.js', 'zeros.bin', 'noise.bin', 'icon.png', 'bad.js', 'plain.txt')) {
    $p = Join-Path $probeRoot $name
    $probe = [WatchScanNative]::ProbeOne($probeRoot, $false, $p, [int64]67108864)
    $raw = [IO.File]::ReadAllBytes($p)
    $ent = Get-ShannonEntropy $raw
    $hash = Get-ContentHash $raw
    $old = Invoke-WatchClassify -Name $probe.Name -Bytes $raw -Entropy $ent -Length ([int64]$raw.LongLength) -Prior $null -FirstRootScan:$false -AsarEntry:$false -Sha256 $hash
    $new = Invoke-WatchClassifyProbe -Probe $probe -Prior $null -FirstRootScan:$false
    if ([bool]$old.Hit -ne [bool]$new.Hit -or [bool]$old.Log -ne [bool]$new.Log) { $probeMatch = $false }
    if ([string]$old.Marker -ne [string]$new.Marker -or [string]$old.StringScan -ne [string]$new.StringScan) { $probeMatch = $false }
    if ((@($old.Literals) -join '|') -ne (@($new.Literals) -join '|')) { $probeMatch = $false }
}
Assert-True $probeMatch 'native probe classification matches the byte-array classifier'
