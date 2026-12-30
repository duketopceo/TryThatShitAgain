Set-StrictMode -Version Latest

function New-WatchScheduledTask {
    param([string]$User, [string]$ScannerPath)
    $pwsh = (Get-Command pwsh -ErrorAction Stop).Source
    $action = New-ScheduledTaskAction -Execute $pwsh -Argument "-NoProfile -File `"$ScannerPath`""
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
    $sample = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15) -RepetitionDuration (New-TimeSpan -Days 9999)
    $trigger.Repetition = $sample.Repetition
    $principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    return New-ScheduledTask -Action $action -Principal $principal -Trigger $trigger -Settings $settings
}

function Register-WatchScheduledTask {
    param([string]$User, [string]$ScannerPath)
    $task = New-WatchScheduledTask -User $User -ScannerPath $ScannerPath
    Register-ScheduledTask -TaskName 'Coding App Watch' -InputObject $task -User $User -Force | Out-Null
}
