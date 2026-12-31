Set-StrictMode -Version Latest

function New-AsarBytes {
    param($Files)
    $blobs = New-Object System.Collections.Generic.List[byte]
    $nodes = @{}
    foreach ($name in @($Files.Keys | Sort-Object)) {
        $parts = @($name -split '/')
        $cursor = $nodes
        for ($i = 0; $i -lt ($parts.Length - 1); $i++) {
            if (-not $cursor.Contains($parts[$i])) {
                $cursor[$parts[$i]] = @{ files = @{} }
            }
            $cursor = $cursor[$parts[$i]].files
        }
        $payload = [byte[]]$Files[$name]
        $offset = $blobs.Count
        if ($payload.Length -gt 0) { $blobs.AddRange($payload) }
        $cursor[$parts[-1]] = @{ offset = "$offset"; size = $payload.Length }
    }
    function Convert-AsarNode {
        param($Node)
        if ($Node.Contains('offset')) {
            return @{ offset = [string]$Node.offset; size = [int]$Node.size }
        }
        $files = @{}
        foreach ($key in @($Node.files.Keys)) {
            $files[$key] = Convert-AsarNode $Node.files[$key]
        }
        return @{ files = $files }
    }
    $rootFiles = @{}
    foreach ($key in @($nodes.Keys)) { $rootFiles[$key] = Convert-AsarNode $nodes[$key] }
    $json = (@{ files = $rootFiles } | ConvertTo-Json -Compress -Depth 20)
    $jsonBytes = [Text.Encoding]::UTF8.GetBytes($json)
    $pad = (4 - ($jsonBytes.Length % 4)) % 4
    $headerPayloadSize = 4 + $jsonBytes.Length + $pad
    $headerBufLen = 4 + $headerPayloadSize
    $stream = New-Object IO.MemoryStream
    $writer = New-Object IO.BinaryWriter $stream
    $writer.Write([uint32]4)
    $writer.Write([uint32]$headerBufLen)
    $writer.Write([uint32]$headerPayloadSize)
    $writer.Write([uint32]$jsonBytes.Length)
    $writer.Write($jsonBytes)
    for ($i = 0; $i -lt $pad; $i++) { $writer.Write([byte]0) }
    if ($blobs.Count -gt 0) { $writer.Write($blobs.ToArray()) }
    $writer.Flush()
    return $stream.ToArray()
}

function Get-NoteLiterals {
    param($Note)
    if ($null -eq $Note) { return ,@() }
    if ($Note.PSObject.Properties.Name -notcontains 'literals') { return ,@() }
    if ($null -eq $Note.literals) { return ,@() }
    return ,@($Note.literals)
}

function Invoke-PathScan {
    param([string]$Store, [string]$Path, [string]$Id = 'fixture', [string]$Product = 'Fixture', [string]$RootName = 'fixture')
    $catalog = @([pscustomobject]@{
        Id = $Id; Product = $Product; RootName = $RootName; Class = 'strict'; Kind = 'path'; Path = $Path
    })
    Invoke-WatchScan -StoreRoot $Store -Catalog $catalog -Appx @{} -NpmRoot $Store -ToastLauncher { param($Note) return 0 } -ProgramsDirectory $Store -ProcessElevated $false | Out-Null
}

$script:TestCount++
$sample = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'fixtures\umber\sample.asar'))
$sampleEntries = @(Read-AsarEntries $sample)
Assert-Equal 1 $sampleEntries.Count 'sample asar has one entry'
Assert-Equal 'a.txt' $sampleEntries[0].Name 'sample entry name'
Assert-Equal 'abc' ([Text.Encoding]::ASCII.GetString($sampleEntries[0].Bytes)) 'sample entry bytes'
$round = @(Read-AsarEntries (New-AsarBytes @{ 'a.txt' = [byte[]](97, 98, 99) }))
Assert-Equal 'abc' ([Text.Encoding]::ASCII.GetString($round[0].Bytes)) 'built asar round-trips'

$script:TestCount++
Initialize-WatchScanNative
$asarNoise = New-Object byte[] 4096
for ($i = 0; $i -lt $asarNoise.Length; $i++) { $asarNoise[$i] = [byte](($i * 71 + 13) % 256) }
$asarBody = New-AsarBytes @{
    'loader.js' = [Text.Encoding]::ASCII.GetBytes("/* wasm */`nconst bios = 'Win32_BIOS';`n")
    'blob.bin' = $asarNoise
    'icon.png' = [byte[]](1, 2, 3, 4)
    'plain.txt' = [Text.Encoding]::ASCII.GetBytes('nothing here')
}
$oldEntries = Read-AsarEntries $asarBody
$nativePrior = New-Object 'System.Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
$nativeEntries = [WatchScanNative]::ProbeAsar('x.asar', $asarBody, $nativePrior, $false)
$asarMatch = ($oldEntries.Count -eq $nativeEntries.Count -and $oldEntries.Count -eq 4)
if ($asarMatch) {
    for ($i = 0; $i -lt $oldEntries.Count; $i++) {
        $e = $oldEntries[$i]
        $n = $nativeEntries[$i]
        $ent = Get-ShannonEntropy $e.Bytes
        $hash = Get-ContentHash $e.Bytes
        $cl = Invoke-WatchClassify -Name $e.Name -Bytes $e.Bytes -Entropy $ent -Length ([int64]$e.Bytes.LongLength) -Prior $null -FirstRootScan:$false -AsarEntry:$true -Sha256 $hash
        $expectKey = 'x.asar\' + ($e.Name -replace '/', '\')
        if ($n.Key -ne $expectKey -or $n.Name -ne $e.Name -or $n.Sha256 -ne $hash) { $asarMatch = $false }
        if ([string]$n.Marker -ne [string]$cl.Marker -or [string]$n.StringScan -ne [string]$cl.StringScan) { $asarMatch = $false }
        if ([bool]$n.Hit -ne [bool]$cl.Hit -or [bool]$n.Log -ne [bool]$cl.Log) { $asarMatch = $false }
        if ((@($n.Literals) -join '|') -ne (@($cl.Literals) -join '|')) { $asarMatch = $false }
    }
}
$badAsar = [byte[]](0, 0, 0, 0, 255, 255, 255, 255, 1, 2, 3, 4, 5, 6, 7, 8)
$badNative = [WatchScanNative]::ProbeAsar('x.asar', $badAsar, $null, $true)
Assert-True ($asarMatch -and $null -eq $badNative) 'native asar classification matches the PowerShell path'

$script:TestCount++
$tree = New-TestStore
$app = Join-Path $tree 'install\app-1.0.0\resources'
New-Item -ItemType Directory -Path $app | Out-Null
[IO.File]::WriteAllBytes((Join-Path $tree 'install\app-1.0.0\snapshot_blob.bin'), (New-Bytes 64 1))
[IO.File]::WriteAllBytes((Join-Path $tree 'install\app-1.0.0\v8_context_snapshot.bin'), (New-Bytes 64 2))
$loader = [Text.Encoding]::ASCII.GetBytes("/* wasm loader */`nconst x = 1;`n")
[IO.File]::WriteAllBytes((Join-Path $app 'app.asar'), (New-AsarBytes @{ 'loader.js' = $loader }))
$store = New-TestStore
$install = Join-Path $tree 'install'
Invoke-PathScan $store $install
Assert-Equal 0 @((Get-WatchNotes $store) | Where-Object { $_.type -eq 'hit' }).Count 'first completed scan stays silent'

$app2 = Join-Path $tree 'install\app-2.0.0\resources'
New-Item -ItemType Directory -Path $app2 | Out-Null
[IO.File]::WriteAllBytes((Join-Path $tree 'install\app-2.0.0\snapshot_blob.bin'), (New-Bytes 64 9))
[IO.File]::WriteAllBytes((Join-Path $tree 'install\app-2.0.0\v8_context_snapshot.bin'), (New-Bytes 64 8))
$loader2 = [Text.Encoding]::ASCII.GetBytes("/* wasm loader */`nconst x = 2;`n")
[IO.File]::WriteAllBytes((Join-Path $app2 'app.asar'), (New-AsarBytes @{ 'loader.js' = $loader2 }))
Remove-Item -LiteralPath (Join-Path $tree 'install\app-1.0.0') -Recurse -Force
Invoke-PathScan $store $install
$afterCopy = @(Get-WatchNotes $store)
Assert-Equal 0 @($afterCopy | Where-Object { $_.type -eq 'hit' }).Count 'version copy writes no hit'
$copyLogs = @($afterCopy | Where-Object { $_.type -eq 'log' -and $_.path -match 'loader\.js' })
Assert-Equal 1 $copyLogs.Count 'script comment change writes one log line'
$noteRaw = [IO.File]::ReadAllText((Join-Path $store 'alerts\alerts.jsonl'))
Assert-True (-not ($noteRaw -match 'sha256')) 'note lines omit baseline hashes'

$script:TestCount++
$umber = New-Object byte[] 4096
for ($i = 0; $i -lt $umber.Length; $i++) { $umber[$i] = [byte]($i % 256) }
[IO.File]::WriteAllBytes((Join-Path $app2 'umber-finch.bin'), $umber)
$loader3 = [Text.Encoding]::ASCII.GetBytes("/* wasm loader */`nconst bios = 'Win32_BIOS';`n")
[IO.File]::WriteAllBytes((Join-Path $app2 'app.asar'), (New-AsarBytes @{ 'loader.js' = $loader3 }))
Invoke-PathScan $store $install
$umberNotes = @(Get-WatchNotes $store)
$umberHits = @($umberNotes | Where-Object { $_.type -eq 'hit' })
Assert-Equal 2 $umberHits.Count 'payload and loader literal write two hits'
$blob = @($umberHits | Where-Object { $_.PSObject.Properties.Name -contains 'path' -and $_.path -match 'umber-finch\.bin' })
$scriptHit = @($umberHits | Where-Object { $_.PSObject.Properties.Name -contains 'path' -and $_.path -match 'loader\.js' })
Assert-Equal 1 $blob.Count 'one hit names umber-finch.bin'
Assert-Equal 1 $scriptHit.Count 'one hit names the asar script'
if ($blob.Count -eq 1) {
    Assert-Equal 4096 $blob[0].bytes 'blob hit records the byte count'
    Assert-True ([double]$blob[0].entropy -ge 7.2) 'blob hit records entropy at or above 7.2'
    Assert-Equal 0 (Get-NoteLiterals $blob[0]).Count 'blob hit names no literal'
}
if ($scriptHit.Count -eq 1) {
    Assert-True ((Get-NoteLiterals $scriptHit[0]) -contains 'Win32_BIOS') 'script hit names Win32_BIOS'
}
Invoke-PathScan $store $install
Assert-Equal 2 @((Get-WatchNotes $store) | Where-Object { $_.type -eq 'hit' }).Count 'the next scan is quiet for both paths'

$script:TestCount++
$shape = New-TestStore
$shapeStore = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $shape 'keep.txt'), (New-Bytes 8 1))
Invoke-PathScan $shapeStore $shape
$font = New-Object byte[] 300
$font[0] = 0x77; $font[1] = 0x4F; $font[2] = 0x46; $font[3] = 0x32
for ($i = 4; $i -lt $font.Length; $i++) { $font[$i] = 255 }
$random = New-Object byte[] 300
for ($i = 0; $i -lt $random.Length; $i++) { $random[$i] = [byte]($i % 256) }
[IO.File]::WriteAllBytes((Join-Path $shape 'font.bin'), $font)
[IO.File]::WriteAllBytes((Join-Path $shape 'random.bin'), $random)
[IO.File]::WriteAllBytes((Join-Path $shape 'small.dll'), (New-Bytes 8 4))
$noise = New-Object byte[] 200
for ($i = 0; $i -lt $noise.Length; $i++) { $noise[$i] = [byte](($i * 17) % 256) }
[IO.File]::WriteAllBytes((Join-Path $shape 'noise.txt'), $noise)
[IO.File]::WriteAllBytes((Join-Path $shape 'low.wasm'), (New-Bytes 32 0))
Invoke-PathScan $shapeStore $shape
$shapeHits = @((Get-WatchNotes $shapeStore) | Where-Object { $_.type -eq 'hit' })
$shapePaths = @($shapeHits | ForEach-Object { [string]$_.path })
Assert-Equal 3 $shapeHits.Count 'wasm, random bin, and small dll hit'
Assert-True ($shapePaths -contains 'low.wasm') 'low-entropy wasm hits by extension'
Assert-True ($shapePaths -contains 'random.bin') 'random bin hits'
Assert-True ($shapePaths -contains 'small.dll') 'dll under 256 bytes hits'
Assert-True ($shapePaths -notcontains 'font.bin') 'font magic renamed to bin does not hit'
Assert-True ($shapePaths -notcontains 'noise.txt') 'short text noise does not hit'

$script:TestCount++
$packedRoot = New-TestStore
$packedStore = New-TestStore
$packed = New-Object byte[] 64
for ($i = 0; $i -lt $packed.Length; $i++) { $packed[$i] = [byte]($(if ($i % 2 -eq 0) { 0 } else { 1 })) }
$packed[0] = 1
$packed[1] = 2
$packed[2] = 3
$packed[3] = 0
[IO.File]::WriteAllBytes((Join-Path $packedRoot 'app.asar'), (New-AsarBytes @{ 'packed.dat' = $packed }))
Invoke-PathScan $packedStore $packedRoot
$packedDoc = Get-Content -LiteralPath (Join-Path $packedStore 'baselines\fixture.json') -Raw | ConvertFrom-Json
$packedRecord = @($packedDoc.paths.PSObject.Properties | Where-Object { $_.Name -match 'packed\.dat' })
Assert-Equal 1 $packedRecord.Count 'compressed entry is in the baseline'
if ($packedRecord.Count -eq 1) {
    $scanText = [string]$packedRecord[0].Value.stringScan
    Assert-Equal 'not-string-scannable' $scanText 'compressed entry is not string-scannable'
}
Assert-Equal 0 @((Get-WatchNotes $packedStore) | Where-Object { $_.type -eq 'hit' }).Count 'compressed entry is not a hit'
$packedNote = [IO.File]::ReadAllText((Join-Path $packedStore 'alerts\alerts.jsonl'))
Assert-True (-not ($packedNote -match 'no loader')) 'a non-text entry is not recorded as no loader'

$script:TestCount++
$editor = New-TestStore
$editorStore = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $editor 'keep.txt'), (New-Bytes 4 1))
Invoke-PathScan $editorStore $editor 'grok-editor' 'Grok Build' 'editor'
[IO.File]::WriteAllBytes((Join-Path $editor 'payload.dll'), (New-Bytes 16 6))
Invoke-PathScan $editorStore $editor 'grok-editor' 'Grok Build' 'editor'
$editorHits = @((Get-WatchNotes $editorStore) | Where-Object { $_.type -eq 'hit' })
Assert-Equal 1 $editorHits.Count 'editor root records the new dll'
if ($editorHits.Count -eq 1) {
    $product = [string]$editorHits[0].product
    Assert-Equal 'Grok Build' $product 'editor hit uses the Grok Build label'
}

$script:TestCount++
$poisonRoot = New-TestStore
$poisonStore = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $poisonRoot 'keep.txt'), (New-Bytes 4 2))
Invoke-PathScan $poisonStore $poisonRoot 'poison' 'Poison'
$poisonLine = '{"type":"dismiss","op":"auditpol /set","replace":"baseline"}' + "`n"
[IO.File]::AppendAllText((Join-Path $poisonStore 'alerts\alerts.jsonl'), $poisonLine)
[IO.File]::WriteAllBytes((Join-Path $poisonRoot 'added.dll'), (New-Bytes 24 5))
Invoke-PathScan $poisonStore $poisonRoot 'poison' 'Poison'
$poisonNotes = @(Get-WatchNotes $poisonStore)
Assert-Equal 1 @($poisonNotes | Where-Object { $_.type -eq 'dismiss' }).Count 'a seeded command line stays data'
$poisonHits = @($poisonNotes | Where-Object { $_.type -eq 'hit' })
Assert-Equal 1 $poisonHits.Count 'seeded command still leaves the payload hit'
if ($poisonHits.Count -eq 1) {
    Assert-True ([string]$poisonHits[0].path -match 'added\.dll') 'payload hit names the new file'
}
$poisonDoc = Get-Content -LiteralPath (Join-Path $poisonStore 'baselines\poison.json') -Raw | ConvertFrom-Json
$poisonNames = @($poisonDoc.paths.PSObject.Properties.Name | Sort-Object)
Assert-Equal 2 $poisonNames.Count 'baseline changes only by the new path'
if ($poisonNames.Count -eq 2) {
    Assert-Equal 'added.dll' $poisonNames[0] 'baseline keeps the new path'
    Assert-Equal 'keep.txt' $poisonNames[1] 'baseline keeps the earlier path'
}
$srcText = (Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'src') -Filter '*.ps1' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
Assert-True (-not ($srcText -match 'auditpol')) 'scanner source does not enable audit policy'

$script:TestCount++
$lateRoot = New-TestStore
$lateFile = Join-Path $lateRoot 'late.dll'
[IO.File]::WriteAllBytes($lateFile, (New-Bytes 16 7))
$lateStore = New-TestStore
$held = [IO.File]::Open($lateFile, 'Open', 'Read', 'None')
try { Invoke-PathScan $lateStore $lateRoot 'late' 'Late' }
finally { $held.Dispose() }
$lateDoc = Get-Content -LiteralPath (Join-Path $lateStore 'baselines\late.json') -Raw | ConvertFrom-Json
$lateState = [string]$lateDoc.paths.'late.dll'.state
Assert-Equal 'unseen' $lateState 'a locked first read stays unseen'
Invoke-PathScan $lateStore $lateRoot 'late' 'Late'
Assert-Equal 0 @((Get-WatchNotes $lateStore) | Where-Object { $_.type -eq 'hit' }).Count 'a later read of an unseen path is not a hit'
$lateAfter = Get-Content -LiteralPath (Join-Path $lateStore 'baselines\late.json') -Raw | ConvertFrom-Json
$lateState2 = [string]$lateAfter.paths.'late.dll'.state
Assert-Equal 'baselined' $lateState2 'the later read becomes baselined'
