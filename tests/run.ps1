Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\roots.ps1')
. (Join-Path $root 'src\store.ps1')
. (Join-Path $root 'src\baseline.ps1')
. (Join-Path $root 'src\note.ps1')
. (Join-Path $root 'src\asar.ps1')
. (Join-Path $root 'src\classify.ps1')
. (Join-Path $root 'src\toast.ps1')
. (Join-Path $root 'src\schedule.ps1')
. (Join-Path $root 'src\collector.ps1')
. (Join-Path $root 'src\scan.ps1')
. (Join-Path $PSScriptRoot 'assert.ps1')

$script:Failures = New-Object System.Collections.Generic.List[string]
Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.tests.ps1' | ForEach-Object {
    . $_.FullName
}

if ($script:Failures.Count -gt 0) {
    $script:Failures | ForEach-Object { Write-Output "FAIL $_" }
    exit 1
}
Write-Output "OK $($script:TestCount) checks"
exit 0
