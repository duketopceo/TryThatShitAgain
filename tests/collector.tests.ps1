Set-StrictMode -Version Latest

function New-CollectorStore {
    $store = New-TestStore
    New-Item -ItemType Directory -Path (Join-Path $store 'baselines') | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $store 'alerts') | Out-Null
    return $store
}

function Write-CollectorBaseline {
    param($Store, [string]$Name, [string]$Product, [string]$Root, [bool]$IsFile, [string]$ChangedAt, [string]$WindowStart)
    $doc = [ordered]@{
        id = $Name
        product = $Product
        rootPath = $Root
        rootIsFile = $IsFile
        versionToken = '2'
        versionChangedAt = $ChangedAt
        versionWindowStart = $WindowStart
        paths = @{}
    }
    [IO.File]::WriteAllText((Join-Path $Store "baselines\$Name.json"), ($doc | ConvertTo-Json -Depth 5))
}

function New-EventXml {
    param([string]$Time, [string]$Name, [string]$Mask, [string]$Image, [string]$Type = 'Key', [int]$Id = 4663)
    return "<Event><System><EventID>$Id</EventID><TimeCreated SystemTime=`"$Time`"/></System><EventData><Data Name=`"ObjectType`">$Type</Data><Data Name=`"ObjectName`">$Name</Data><Data Name=`"AccessMask`">$Mask</Data><Data Name=`"ProcessName`">$Image</Data><Data Name=`"ProcessId`">10</Data></EventData></Event>"
}

function Invoke-CollectorCase {
    param($Store, [string[]]$Xml, [hashtable]$Coverage, $Policy = @{ Success = $true; Failure = $false }, $Ace = $true, [int]$Flood = 100, $Drop, $Before)
    Invoke-WatchCollector -StoreRoot $Store -EventXml $Xml -Policy $Policy -AcePresent $Ace -Coverage $Coverage -FloodThreshold $Flood -DropPrivilege $Drop -BeforeNoteOpen $Before | Out-Null
}

$script:QuietCover = @{
    'C:\apps\claude.exe' = @{ Days = 7; PriorQuery = $false; Gap = $false }
}

$script:TestCount++
$off = New-CollectorStore
Write-CollectorBaseline $off 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$fixture = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures\4663\query.xml'))
Invoke-CollectorCase $off @($fixture) $script:QuietCover @{ Success = $false; Failure = $false } $false
$offNotes = @(Get-Content -LiteralPath (Join-Path $off 'alerts\alerts.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Equal 1 $offNotes.Count 'a missing policy writes one line'
$offText = [string]($offNotes[0].text)
Assert-Equal 'signal is off' $offText 'a missing policy says the signal is off'
Assert-Equal 0 @($offNotes | Where-Object { $_.type -eq 'hit' }).Count 'a missing policy writes no hit'

$script:TestCount++
$hitStore = New-CollectorStore
Write-CollectorBaseline $hitStore 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
Invoke-CollectorCase $hitStore @($fixture) $script:QuietCover
$hitNotes = @(Get-Content -LiteralPath (Join-Path $hitStore 'alerts\alerts.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Equal 1 $hitNotes.Count 'a quiet identity inside the window writes one hit'
$hitText = [string]($hitNotes[0].text)
$hitPath = [string]($hitNotes[0].path)
Assert-True ($hitText -match 'Cryptography value query') 'the hit says a Cryptography value query'
Assert-True ($hitText -match 'does not prove the program launched') 'the hit says coverage does not prove a launch'
Assert-True (-not ($hitText -match 'MachineGuid')) 'the hit does not name MachineGuid'
Assert-Equal 'C:\apps\claude.exe' $hitPath 'the hit uses the version-stripped image'
Assert-True (-not ((Get-Content -LiteralPath (Join-Path $hitStore 'alerts\alerts.jsonl') -Raw) -match '4242')) 'the hit does not use the process id'

$script:TestCount++
$seen = New-CollectorStore
Write-CollectorBaseline $seen 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$seenCover = @{ 'C:\apps\claude.exe' = @{ Days = 7; PriorQuery = $true; Gap = $false } }
Invoke-CollectorCase $seen @($fixture) $seenCover
Assert-Equal 0 @(Get-Content -LiteralPath (Join-Path $seen 'alerts\alerts.jsonl') | Where-Object { $_ -match '"hit"' }).Count 'an identity already seen during the week is not a hit'

$script:TestCount++
$outside = New-CollectorStore
Write-CollectorBaseline $outside 'codex' 'Codex' 'C:\Program Files\WindowsApps\OpenAI.Codex_1.0.0_x64__8wekyb3d8bbwe' $false '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$outsideXml = @(
    (New-EventXml '2026-12-30T12:30:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\Windows\notepad.exe'),
    (New-EventXml '2026-12-30T12:30:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\Users\kimba\AppData\Local\GrokBot\GrokBot.exe'),
    (New-EventXml '2026-12-30T12:30:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime_1.0.0_x64__8wekyb3d8bbwe\Codex.exe')
)
Invoke-CollectorCase $outside $outsideXml @{}
$outsideText = ''
$outsideNote = Join-Path $outside 'alerts\alerts.jsonl'
if (Test-Path -LiteralPath $outsideNote) { $outsideText = [IO.File]::ReadAllText($outsideNote) }
Assert-True (-not ($outsideText -match '"hit"')) 'paths outside the catalog are not hits'

$script:TestCount++
$between = New-CollectorStore
Write-CollectorBaseline $between 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$betweenXml = New-EventXml '2026-12-30T11:30:00.0000000Z' 'HKLM\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\apps\app-2.0.0\claude.exe'
Invoke-CollectorCase $between @($betweenXml) $script:QuietCover
$betweenNotes = @(Get-Content -LiteralPath (Join-Path $between 'alerts\alerts.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Equal 1 @($betweenNotes | Where-Object { $_.type -eq 'hit' }).Count 'an event since the previous scan and inside the hour is a hit'
$betweenPath = [string]($betweenNotes[0].path)
Assert-Equal 'C:\apps\claude.exe' $betweenPath 'the app version segment is not part of the identity'

$script:TestCount++
$down = New-CollectorStore
Write-CollectorBaseline $down 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$downCover = @{ 'C:\apps\claude.exe' = @{ Days = 7; PriorQuery = $false; Gap = $false; DownFrom = '2026-12-30T12:20:00.0000000Z'; DownTo = '2026-12-30T12:40:00.0000000Z' } }
Invoke-CollectorCase $down @($fixture) $downCover
$downText = [IO.File]::ReadAllText((Join-Path $down 'alerts\alerts.jsonl'))
Assert-True (-not ($downText -match '"type":"hit"')) 'an event during collector downtime is not a hit'

$script:TestCount++
$late = New-CollectorStore
Write-CollectorBaseline $late 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$lateXml = New-EventXml '2026-12-30T13:00:01.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\apps\claude.exe'
Invoke-CollectorCase $late @($lateXml) $script:QuietCover
$lateNote = Join-Path $late 'alerts\alerts.jsonl'
$lateText = ''
if (Test-Path -LiteralPath $lateNote) { $lateText = [IO.File]::ReadAllText($lateNote) }
Assert-True (-not ($lateText -match '"hit"')) 'an event after the window ends is not a hit'

$script:TestCount++
$mask = New-CollectorStore
Write-CollectorBaseline $mask 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$maskXml = New-EventXml '2026-12-30T12:30:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x2' 'C:\apps\claude.exe'
Invoke-CollectorCase $mask @($maskXml) $script:QuietCover
$maskNote = Join-Path $mask 'alerts\alerts.jsonl'
$maskText = ''
if (Test-Path -LiteralPath $maskNote) { $maskText = [IO.File]::ReadAllText($maskNote) }
Assert-True (-not ($maskText -match '"hit"')) 'an access mask without query value is not a hit'

$script:TestCount++
$flood = New-CollectorStore
Write-CollectorBaseline $flood 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$floodXml = @(
    (New-EventXml '2026-12-30T12:10:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\apps\claude.exe'),
    (New-EventXml '2026-12-30T12:20:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\apps\claude.exe'),
    (New-EventXml '2026-12-30T12:40:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' 'C:\apps\claude.exe')
)
Invoke-CollectorCase $flood $floodXml $script:QuietCover @{ Success = $true; Failure = $false } $true 2
$floodNotes = @(Get-Content -LiteralPath (Join-Path $flood 'alerts\alerts.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Equal 2 $floodNotes.Count 'a flood keeps the first hit and one stop line'
$floodType = [string]($floodNotes[0].type)
$floodStop = [string]($floodNotes[1].text)
Assert-Equal 'hit' $floodType 'the first flood line is the identity hit'
Assert-Equal 'volume stopped' $floodStop 'the second flood line says volume stopped'
Assert-True (-not ($floodStop -match 'signal is off')) 'the volume line is not the policy-missing line'

$script:TestCount++
$source = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'src\collector.ps1'))
Assert-True (-not ($source -match 'auditpol')) 'collector source does not enable audit policy'
Assert-True (-not ($source -match 'note\.ps1')) 'collector source does not load the note writer'
Assert-True (-not ($source -match 'ToastNotification')) 'collector source does not toast'
Assert-True (-not ($source -match '(?m)^\s*\.\s+.*\.ps1')) 'collector source does not load another repo script'

$script:TestCount++
$linkStore = New-CollectorStore
Write-CollectorBaseline $linkStore 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$realAlerts = Join-Path (New-TestStore) 'alerts'
New-Item -ItemType Directory -Path $realAlerts | Out-Null
$target = Join-Path $realAlerts 'alerts.jsonl'
[IO.File]::WriteAllText($target, "ORIGINAL`n")
$link = Join-Path $linkStore 'alerts'
Remove-Item -LiteralPath $link -Recurse -Force
New-Item -ItemType Junction -Path $link -Target $realAlerts | Out-Null
Invoke-CollectorCase $linkStore @($fixture) $script:QuietCover
Assert-Equal "ORIGINAL`n" ([IO.File]::ReadAllText($target)) 'a junction note path is not written through'

$script:TestCount++
$breakStore = New-CollectorStore
Write-CollectorBaseline $breakStore 'fixture' 'Fixture' "C:\apps\`nclaude.exe" $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
$breakXml = New-EventXml '2026-12-30T12:30:00.0000000Z' '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography' '0x1' "C:\apps\`nclaude.exe"
Invoke-CollectorCase $breakStore @($breakXml) @{ "C:\apps\`nclaude.exe" = @{ Days = 7; PriorQuery = $false; Gap = $false } }
$breakNote = Join-Path $breakStore 'alerts\alerts.jsonl'
$breakText = ''
if (Test-Path -LiteralPath $breakNote) { $breakText = [IO.File]::ReadAllText($breakNote) }
Assert-True (-not ($breakText -match '"hit"')) 'a field that contains a line break is not appended'

$script:TestCount++
$priv = @{ Enabled = $true }
$script:PrivilegeAtOpen = $null
$privStore = New-CollectorStore
Write-CollectorBaseline $privStore 'fixture' 'Fixture' 'C:\apps\claude.exe' $true '2026-12-30T12:00:00.0000000Z' '2026-12-30T11:00:00.0000000Z'
Invoke-CollectorCase $privStore @($fixture) $script:QuietCover @{ Success = $true; Failure = $false } $true 100 { $priv.Enabled = $false } { $script:PrivilegeAtOpen = $priv.Enabled }
Assert-Equal $false $script:PrivilegeAtOpen 'the security privilege is disabled before the note open'

$script:TestCount++
$versionRoot = New-TestStore
$versionStore = New-TestStore
$versionPrograms = New-TestStore
$cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
$otherSource = Join-Path $env:SystemRoot 'System32\where.exe'
$tool = Join-Path $versionRoot 'tool.exe'
$other = Join-Path $versionRoot 'other.exe'
Copy-Item -LiteralPath $cmd -Destination $tool
Copy-Item -LiteralPath $otherSource -Destination $other
$cmdVersion = [string]((Get-Item -LiteralPath $tool).VersionInfo.FileVersion)
$otherVersion = [string]((Get-Item -LiteralPath $other).VersionInfo.FileVersion)
Assert-True (-not [string]::IsNullOrWhiteSpace($cmdVersion)) 'the sample executable has a file version'
Assert-True ($cmdVersion -ne $otherVersion) 'the replacement executable has a different file version'
$versionCatalog = @([pscustomobject]@{ Id = 'tool'; Product = 'Fixture'; Class = 'strict'; Kind = 'file'; Path = $tool })
$noToast = { param($Note) return 0 }
Invoke-WatchScan -StoreRoot $versionStore -Catalog $versionCatalog -Appx @{} -NpmRoot $versionStore -ToastLauncher $noToast -ProgramsDirectory $versionPrograms -ProcessElevated $false | Out-Null
$firstDoc = Get-Content -LiteralPath (Join-Path $versionStore 'baselines\tool.json') -Raw | ConvertFrom-Json
$recordedVersion = [string]($firstDoc.versionToken)
Assert-Equal $cmdVersion $recordedVersion 'the first scan records the file version'
Assert-True ([string]::IsNullOrWhiteSpace([string]($firstDoc.versionChangedAt))) 'the first file version does not open the window'
Copy-Item -LiteralPath $other -Destination $tool -Force
Invoke-WatchScan -StoreRoot $versionStore -Catalog $versionCatalog -Appx @{} -NpmRoot $versionStore -ToastLauncher $noToast -ProgramsDirectory $versionPrograms -ProcessElevated $false | Out-Null
$secondDoc = Get-Content -LiteralPath (Join-Path $versionStore 'baselines\tool.json') -Raw | ConvertFrom-Json
$changedVersion = [string]($secondDoc.versionToken)
Assert-Equal $otherVersion $changedVersion 'a changed file version is the new token'
Assert-True (-not [string]::IsNullOrWhiteSpace([string]($secondDoc.versionChangedAt))) 'a changed file version opens the window'
$windowStart = [datetime]($secondDoc.versionWindowStart)
$previousScan = [datetime]($firstDoc.scannedAt)
Assert-Equal $previousScan.ToUniversalTime().Ticks $windowStart.ToUniversalTime().Ticks 'the window starts at the previous completed scan'

$script:TestCount++
$hashRoot = New-TestStore
$hashStore = New-TestStore
$hashPrograms = New-TestStore
$hashFile = Join-Path $hashRoot 'payload.bin'
[IO.File]::WriteAllBytes($hashFile, (New-Bytes 32 1))
$hashCatalog = @([pscustomobject]@{ Id = 'hash'; Product = 'Fixture'; Class = 'strict'; Kind = 'file'; Path = $hashFile })
Invoke-WatchScan -StoreRoot $hashStore -Catalog $hashCatalog -Appx @{} -NpmRoot $hashStore -ToastLauncher $noToast -ProgramsDirectory $hashPrograms -ProcessElevated $false | Out-Null
[IO.File]::WriteAllBytes($hashFile, (New-Bytes 32 2))
Invoke-WatchScan -StoreRoot $hashStore -Catalog $hashCatalog -Appx @{} -NpmRoot $hashStore -ToastLauncher $noToast -ProgramsDirectory $hashPrograms -ProcessElevated $false | Out-Null
$hashDoc = Get-Content -LiteralPath (Join-Path $hashStore 'baselines\hash.json') -Raw | ConvertFrom-Json
Assert-True ([string]::IsNullOrWhiteSpace([string]($hashDoc.versionChangedAt))) 'a hash change with no version field does not open the window'
