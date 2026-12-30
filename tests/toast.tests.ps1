Set-StrictMode -Version Latest

function Invoke-ToastScan {
    param(
        [string]$Store,
        [string]$Path,
        $Launcher,
        [string]$Programs,
        [bool]$Elevated = $false,
        [string]$Id = 'fixture',
        [string]$Product = 'Fixture'
    )
    $catalog = @([pscustomobject]@{
        Id = $Id; Product = $Product; RootName = 'fixture'; Class = 'strict'; Kind = 'path'; Path = $Path
    })
    Invoke-WatchScan -StoreRoot $Store -Catalog $catalog -Appx @{} -NpmRoot $Store -ToastLauncher $Launcher -ProgramsDirectory $Programs -ProcessElevated $Elevated | Out-Null
}

$script:TestCount++
$orderRoot = New-TestStore
$orderStore = New-TestStore
$orderPrograms = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $orderRoot 'keep.txt'), (New-Bytes 4 1))
$script:ToastCalls = New-Object System.Collections.Generic.List[string]
$orderLauncher = {
    param($Note)
    $notePath = Join-Path $orderStore 'alerts\alerts.jsonl'
    $onDisk = [IO.File]::ReadAllText($notePath)
    if ($onDisk -match [regex]::Escape([string]$Note.path)) { $script:ToastCalls.Add('hit-on-disk') }
    else { $script:ToastCalls.Add('missing') }
    return 0
}
Invoke-ToastScan $orderStore $orderRoot $orderLauncher $orderPrograms
Assert-Equal 0 $script:ToastCalls.Count 'a scan with no hit does not start the toast helper'
[IO.File]::WriteAllBytes((Join-Path $orderRoot 'added.dll'), (New-Bytes 16 2))
Invoke-ToastScan $orderStore $orderRoot $orderLauncher $orderPrograms
Assert-Equal 1 $script:ToastCalls.Count 'a flushed hit starts the helper once'
if ($script:ToastCalls.Count -eq 1) {
    Assert-Equal 'hit-on-disk' $script:ToastCalls[0] 'the helper starts only after the hit line is on disk'
}

$script:TestCount++
$xml = New-WatchToastXml -Product 'Fixture' -Path 'a<b>.dll' -Literals @('ms-settings:privacy')
$xmlDoc = [xml]$xml
$textNodes = @($xmlDoc.toast.visual.binding.text)
Assert-True ($textNodes.Count -ge 2) 'toast xml has text nodes'
$decoded = @($textNodes | ForEach-Object { [string]$_.'#text' }) -join "`n"
Assert-True ($decoded -match 'a<b>\.dll') 'markup in a path stays text'
Assert-True ($decoded -match 'ms-settings:privacy') 'a non-http uri stays text'
Assert-True ($xml -match 'a&lt;b&gt;\.dll') 'markup in a path is escaped'
Assert-True (-not ($xml -match '<image')) 'toast xml has no image node'
Assert-True (-not ($xml -match 'http://')) 'toast xml has no http image uri'
Assert-True (-not ($xml -match 'https://')) 'toast xml has no https image uri'

$script:TestCount++
$failRoot = New-TestStore
$failStore = New-TestStore
$failPrograms = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $failRoot 'keep.txt'), (New-Bytes 4 1))
$script:FailCalls = 0
$failLauncher = { param($Note) $script:FailCalls++; return 7 }
Invoke-ToastScan $failStore $failRoot $failLauncher $failPrograms
[IO.File]::WriteAllBytes((Join-Path $failRoot 'bad.dll'), (New-Bytes 16 3))
Invoke-ToastScan $failStore $failRoot $failLauncher $failPrograms
$failNotes = @(Get-WatchNotes $failStore)
$failHits = @($failNotes | Where-Object { $_.type -eq 'hit' })
Assert-Equal 1 $failHits.Count 'a failed helper leaves the hit line in place'
$failToast = @($failNotes | Where-Object { $_.type -eq 'toast' -and [string]$_.result -eq 'toast not shown' })
Assert-Equal 1 $failToast.Count 'a failed helper appends toast not shown once'
Invoke-ToastScan $failStore $failRoot $failLauncher $failPrograms
Assert-Equal 1 $script:FailCalls 'the same hit does not start the helper again'

$script:TestCount++
$collectorRoot = New-TestStore
$collectorStore = New-TestStore
$collectorPrograms = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $collectorRoot 'keep.txt'), (New-Bytes 4 1))
$script:CollectorStarts = 0
$quietLauncher = { param($Note) $script:CollectorStarts++; return 0 }
Invoke-ToastScan $collectorStore $collectorRoot $quietLauncher $collectorPrograms
Add-WatchNote -StoreRoot $collectorStore -Record @{
    type = 'hit'; time = '2026-12-30T00:00:00.0000000Z'; product = 'Fixture'
    path = 'from-collector.dll'; bytes = 12; entropy = 1.0; literals = @()
}
Invoke-ToastScan $collectorStore $collectorRoot $quietLauncher $collectorPrograms
Assert-Equal 1 $script:CollectorStarts 'a collector hit already on disk starts the helper once'
Invoke-ToastScan $collectorStore $collectorRoot $quietLauncher $collectorPrograms
Assert-Equal 1 $script:CollectorStarts 'that collector hit is not toasted twice'
$scannerText = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'src\scan.ps1'))
Assert-True (-not ($scannerText -match 'collector\.ps1')) 'the scanner does not start the collector'

$script:TestCount++
$task = New-WatchScheduledTask -User 'cyberpowa\kimba' -ScannerPath 'C:\coding-app-watch\src\scan.ps1'
$taskTriggers = @($task.Triggers)
Assert-Equal 1 $taskTriggers.Count 'the schedule has one trigger'
Assert-True ($taskTriggers[0].CimClass.CimClassName -match 'Logon') 'the trigger is interactive logon'
$interval = [string]$taskTriggers[0].Repetition.Interval
$level = [string]$task.Principal.RunLevel
$logon = [string]$task.Principal.LogonType
$userId = [string]$task.Principal.UserId
Assert-Equal 'PT15M' $interval 'the trigger repeats every 15 minutes'
Assert-Equal 'Limited' $level 'the principal is limited integrity'
Assert-Equal 'Interactive' $logon 'the task runs only while the user is logged on'
Assert-Equal 'cyberpowa\kimba' $userId 'the principal is that user'
Assert-True ([string]$task.Actions[0].Execute -notmatch 'WindowsPowerShell\\v1\.0') 'the scheduled scanner is not the toast host'

$script:TestCount++
$start = Get-WatchToastProcessStart -XmlPath 'C:\temp\toast.xml' -HelperPath 'C:\coding-app-watch\src\toast.ps1'
Assert-True ([string]$start.FileName -match 'WindowsPowerShell\\v1\.0\\powershell\.exe') 'the toast host is Windows PowerShell 5.1'
$startArgs = @($start.Arguments) -join ' '
Assert-True ($startArgs -match '(^|\s)5\.1(\s|$)') 'the toast host is started as version 5.1'
Assert-True ([string]$start.FileName -notmatch 'pwsh') 'PowerShell 7 is not selected to load the toast type'

$script:TestCount++
$linkRoot = New-TestStore
$linkStore = New-TestStore
$linkPrograms = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $linkRoot 'keep.txt'), (New-Bytes 4 1))
Invoke-ToastScan $linkStore $linkRoot ({ param($Note) return 0 }) $linkPrograms
[IO.File]::WriteAllBytes((Join-Path $linkRoot 'link.dll'), (New-Bytes 16 4))
Invoke-ToastScan $linkStore $linkRoot ({ param($Note) return 0 }) $linkPrograms
$links = @(Get-ChildItem -LiteralPath $linkPrograms -Filter '*.lnk' -File)
Assert-Equal 1 $links.Count 'the first toast creates one shortcut'
$linkBytes = [IO.File]::ReadAllBytes($links[0].FullName)
$linkText = [Text.Encoding]::Unicode.GetString($linkBytes)
Assert-True ($linkText -match 'Kimba\.CodingAppWatch') 'the shortcut carries the fixed app id'
Invoke-ToastScan $linkStore $linkRoot ({ param($Note) return 0 }) $linkPrograms
Assert-Equal 1 @(Get-ChildItem -LiteralPath $linkPrograms -Filter '*.lnk' -File).Count 'a later scan does not add a second shortcut'

$script:TestCount++
$highRoot = New-TestStore
$highStore = New-TestStore
$highPrograms = New-TestStore
[IO.File]::WriteAllBytes((Join-Path $highRoot 'keep.txt'), (New-Bytes 4 1))
$script:HighCalls = 0
Invoke-ToastScan $highStore $highRoot ({ param($Note) $script:HighCalls++; return 0 }) $highPrograms
[IO.File]::WriteAllBytes((Join-Path $highRoot 'high.dll'), (New-Bytes 16 5))
Invoke-ToastScan $highStore $highRoot ({ param($Note) $script:HighCalls++; return 0 }) $highPrograms -Elevated $true
Assert-Equal 0 $script:HighCalls 'an elevated scanner does not start the helper'
$highNotes = @(Get-WatchNotes $highStore)
Assert-Equal 1 @($highNotes | Where-Object { $_.type -eq 'hit' }).Count 'an elevated scanner still keeps the hit'
Assert-Equal 1 @($highNotes | Where-Object { $_.type -eq 'toast' -and [string]$_.result -eq 'toast not shown' }).Count 'an elevated scanner records toast not shown'

$script:TestCount++
$srcAll = (Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'src') -Filter '*.ps1' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
Assert-True (-not ($srcAll -match 'auditpol')) 'source does not enable audit policy'
Assert-True (-not ($srcAll -match 'BurntToast')) 'source does not use BurntToast'
Assert-True (-not ($srcAll -match 'WindowsAppSDK')) 'source does not use the Windows App SDK'
Assert-True (-not ($srcAll -match 'Microsoft\.Windows\.SDK\.NET')) 'source does not reference the Windows App SDK package'
