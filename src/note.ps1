Set-StrictMode -Version Latest

function Get-WatchNotePath {
    param([string]$StoreRoot)
    return (Join-Path $StoreRoot 'alerts\alerts.jsonl')
}

function Add-WatchNote {
    param([string]$StoreRoot, $Record)
    $path = Get-WatchNotePath $StoreRoot
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $json = ($Record | ConvertTo-Json -Compress -Depth 8) + "`n"
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $stream = [IO.File]::Open($path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
    }
    finally {
        $stream.Dispose()
    }
}

function Get-WatchNotes {
    param([string]$StoreRoot)
    $path = Get-WatchNotePath $StoreRoot
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $notes = @()
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $parsed = $line | ConvertFrom-Json
        }
        catch {
            continue
        }
        if ($null -ne $parsed) { $notes += $parsed }
    }
    return $notes
}
