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
