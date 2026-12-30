Set-StrictMode -Version Latest

function Initialize-WatchStore {
    param([string]$StoreRoot)
    if ([string]::IsNullOrWhiteSpace($StoreRoot)) {
        $StoreRoot = Join-Path $env:ProgramData 'coding-app-watch'
    }
    New-Item -ItemType Directory -Force -Path $StoreRoot | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StoreRoot 'baselines') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StoreRoot 'alerts') | Out-Null
    return (Resolve-Path -LiteralPath $StoreRoot).Path
}

function Test-StoreOverlapsRoot {
    param([string]$StoreRoot, [string]$RootPath, [bool]$IsFile)
    if ([string]::IsNullOrWhiteSpace($RootPath)) { return $false }
    $store = [IO.Path]::GetFullPath($StoreRoot).TrimEnd('\')
    $root = [IO.Path]::GetFullPath($(if ($IsFile) { Split-Path -Parent $RootPath } else { $RootPath })).TrimEnd('\')
    $storeCmp = $store.ToLowerInvariant()
    $rootCmp = $root.ToLowerInvariant()
    return ($storeCmp.StartsWith($rootCmp + '\') -or $storeCmp -eq $rootCmp -or $rootCmp.StartsWith($storeCmp + '\'))
}

function Open-ScanLock {
    param([string]$StoreRoot)
    $path = Join-Path $StoreRoot 'scan.lock'
    try {
        return [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    catch {
        return $null
    }
}
