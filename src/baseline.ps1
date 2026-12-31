Set-StrictMode -Version Latest

function ConvertTo-BaselineKey {
    param([string]$RootPath, [string]$FilePath, [bool]$RootIsFile)
    if ($RootIsFile) { return [IO.Path]::GetFileName($FilePath) }
    $rel = $FilePath.Substring($RootPath.TrimEnd('\').Length).TrimStart('\')
    $parts = @($rel -split '\\')
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = $false
    $last = $parts.Count - 1
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $part = $parts[$i]
        if (-not $removed -and $i -lt $last -and $part -like 'app-*') { $removed = $true; continue }
        $kept.Add($part)
    }
    return ($kept -join '\')
}

function Initialize-WatchScanNative {
    if ('WatchScanNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Security.Cryptography;
public sealed class WatchDigest {
    public long Length;
    public string Sha256;
    public double Entropy;
    public byte[] Bytes;
    public bool Truncated;
}
public static class WatchScanNative {
    public static double Entropy(byte[] bytes) {
        if (bytes == null || bytes.Length == 0) return 0.0;
        int[] counts = new int[256];
        for (int i = 0; i < bytes.Length; i++) counts[bytes[i]]++;
        double n = bytes.Length;
        double e = 0.0;
        for (int i = 0; i < 256; i++) {
            if (counts[i] == 0) continue;
            double p = counts[i] / n;
            e -= p * Math.Log(p, 2.0);
        }
        return e;
    }
    public static string Sha256Hex(byte[] bytes) {
        if (bytes == null) bytes = new byte[0];
        using (var h = SHA256.Create()) {
            return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
        }
    }
    public static bool IsText(byte[] bytes) {
        if (bytes == null) return false;
        for (int i = 0; i < bytes.Length; i++) {
            byte b = bytes[i];
            if (b == 0) return false;
            if (b == 9 || b == 10 || b == 13) continue;
            if (b < 0x20 || b > 0x7E) return false;
        }
        return true;
    }
    public static bool ExcludedExtension(string name) {
        string ext = Path.GetExtension(name);
        if (string.IsNullOrEmpty(ext)) return false;
        switch (ext.ToLowerInvariant()) {
            case ".png": case ".jpg": case ".jpeg": case ".gif": case ".bmp":
            case ".ico": case ".webp": case ".ttf": case ".otf": case ".woff":
            case ".woff2": case ".pak":
                return true;
        }
        return false;
    }
    public static bool ExcludedMagic(byte[] b) {
        if (b == null || b.Length < 4) return false;
        uint v = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | (uint)b[3];
        switch (v) {
            case 0x89504e47: case 0xffd8ffe0: case 0xffd8ffe1: case 0xffd8ffdb:
            case 0x47494638: case 0x774f4646: case 0x774f4632: case 0x00010000:
            case 0x4f54544f:
                return true;
        }
        return false;
    }
    static double EntropyFromCounts(int[] counts, long total) {
        if (total <= 0) return 0.0;
        double n = total;
        double e = 0.0;
        for (int i = 0; i < 256; i++) {
            if (counts[i] == 0) continue;
            double p = counts[i] / n;
            e -= p * Math.Log(p, 2.0);
        }
        return e;
    }
    static string Hex(byte[] hash) {
        return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
    }
    public static WatchDigest Digest(string path, long cap, bool keepAll) {
        try {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan)) {
                long length = fs.Length;
                bool keep = keepAll || length <= cap;
                if (keep && length <= int.MaxValue) {
                    byte[] data = new byte[length];
                    int read = 0;
                    while (read < data.Length) {
                        int n = fs.Read(data, read, data.Length - read);
                        if (n <= 0) break;
                        read += n;
                    }
                    if (read != data.Length) return null;
                    long afterKeep = 0;
                    try { afterKeep = new FileInfo(path).Length; } catch { return null; }
                    if (afterKeep != length) return null;
                    WatchDigest full = new WatchDigest();
                    full.Length = length;
                    full.Sha256 = Sha256Hex(data);
                    full.Entropy = Entropy(data);
                    full.Bytes = data;
                    full.Truncated = false;
                    return full;
                }
                int bufSize = (int)Math.Min(1 << 20, Math.Max(1, length));
                byte[] buffer = new byte[bufSize];
                int[] counts = new int[256];
                byte[] head = new byte[4];
                int headCount = 0;
                long total = 0;
                string hex;
                using (var sha = SHA256.Create()) {
                    int n;
                    while ((n = fs.Read(buffer, 0, buffer.Length)) > 0) {
                        for (int i = 0; i < n; i++) counts[buffer[i]]++;
                        if (headCount < 4) {
                            for (int i = 0; i < n && headCount < 4; i++) head[headCount++] = buffer[i];
                        }
                        sha.TransformBlock(buffer, 0, n, null, 0);
                        total += n;
                    }
                    sha.TransformFinalBlock(buffer, 0, 0);
                    hex = Hex(sha.Hash);
                }
                if (total != length) return null;
                long after = 0;
                try { after = new FileInfo(path).Length; } catch { return null; }
                if (after != length) return null;
                WatchDigest d = new WatchDigest();
                d.Length = length;
                d.Sha256 = hex;
                d.Entropy = EntropyFromCounts(counts, total);
                byte[] h = new byte[headCount];
                Array.Copy(head, h, headCount);
                d.Bytes = h;
                d.Truncated = true;
                return d;
            }
        }
        catch {
            return null;
        }
    }
}
'@
}

function Get-ShannonEntropy {
    param([byte[]]$Bytes)
    Initialize-WatchScanNative
    return [WatchScanNative]::Entropy($Bytes)
}

function Get-SharedFileDigest {
    param([string]$Path, [int64]$CapBytes = 67108864)
    Initialize-WatchScanNative
    $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    $keepAll = $ext -in @('.asar', '.js', '.mjs', '.cjs', '.json', '.html')
    return [WatchScanNative]::Digest($Path, $CapBytes, $keepAll)
}

function Read-SharedBytes {
    param([string]$Path, [int64]$CapBytes = 67108864)
    try {
        $digest = Get-SharedFileDigest -Path $Path -CapBytes $CapBytes
        if ($null -eq $digest) { return @{ Ok = $false } }
        return @{
            Ok = $true
            Length = [int64]$digest.Length
            Sha256 = $digest.Sha256
            Entropy = $digest.Entropy
            Bytes = $digest.Bytes
            Truncated = [bool]$digest.Truncated
        }
    }
    catch {
        return @{ Ok = $false }
    }
}

function Test-ReparsePath {
    param([string]$Path)
    try {
        $current = $Path
        while (-not [string]::IsNullOrWhiteSpace($current)) {
            if (Test-Path -LiteralPath $current) {
                $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
            }
            $parent = Split-Path -Parent $current
            if ($parent -eq $current) { break }
            $current = $parent
        }
    }
    catch { return $false }
    return $false
}

function Get-VersionToken {
    param([string]$RootPath, [bool]$IsFile, [string]$VersionHint, [ref]$ReadFailed)
    if (-not [string]::IsNullOrWhiteSpace($VersionHint)) { return $VersionHint }
    $probe = $(if ($IsFile) { Split-Path -Parent $RootPath } else { $RootPath })
    if ([string]::IsNullOrWhiteSpace($probe)) { return $null }
    $leaf = Split-Path -Leaf $probe
    if ($leaf -like 'app-*') { return $leaf }
    foreach ($rel in @('resources\app\package.json', 'package.json')) {
        $pkg = Join-Path $probe $rel
        if (Test-Path -LiteralPath $pkg) {
            try {
                $json = Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json
                if ($json.PSObject.Properties.Name -contains 'version' -and -not [string]::IsNullOrWhiteSpace([string]$json.version)) {
                    return [string]$json.version
                }
            }
            catch {
                if ($ReadFailed) { $ReadFailed.Value = $true }
                return $null
            }
        }
    }
    $exe = $(if ($IsFile) { $RootPath } else { $null })
    if (-not $exe) {
        $named = @(Get-ChildItem -LiteralPath $probe -Filter *.exe -File -ErrorAction SilentlyContinue)
        if ($named.Count -ge 1) { $exe = $named[0].FullName }
    }
    if ($exe -and (Test-Path -LiteralPath $exe)) {
        $version = [string](Get-Item -LiteralPath $exe).VersionInfo.FileVersion
        if (-not [string]::IsNullOrWhiteSpace($version)) { return $version }
    }
    return $null
}

function Get-BaselinePath {
    param([string]$StoreRoot, [string]$Id)
    return (Join-Path $StoreRoot "baselines\$Id.json")
}

function Read-BaselineFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

function Get-FileIdentity {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Write-BaselineFile {
    param([string]$Path, $Document, $ExpectedIdentity)
    $dir = Split-Path -Parent $Path
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $current = Get-FileIdentity $Path
    if ($ExpectedIdentity -ne $current) {
        return $false
    }
    $tmp = "$Path.tmp"
    $json = $Document | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($tmp, $json)
    if ((Get-FileIdentity $Path) -ne $ExpectedIdentity) {
        Remove-Item -LiteralPath $tmp -Force
        return $false
    }
    Move-Item -LiteralPath $tmp -Destination $Path -Force
    return $true
}

function ConvertTo-ExtendedPath {
    param([string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\?\')) { return $full }
    if ($full.StartsWith('\\')) { return '\\?\UNC\' + $full.Substring(2) }
    return '\\?\' + $full
}

function ConvertFrom-ExtendedPath {
    param([string]$Path)
    if ($Path.StartsWith('\\?\UNC\')) { return '\\' + $Path.Substring(8) }
    if ($Path.StartsWith('\\?\')) { return $Path.Substring(4) }
    return $Path
}

function Get-Inventory {
    param([string]$RootPath, [bool]$IsFile)
    if ($IsFile) {
        if (-not (Test-Path -LiteralPath $RootPath)) { return @{ Status = 'unresolved'; Files = @() } }
        if (Test-ReparsePath $RootPath) { return @{ Status = 'unseen'; Files = @() } }
        return @{ Status = 'ok'; Files = @($RootPath) }
    }
    if (-not (Test-Path -LiteralPath $RootPath)) { return @{ Status = 'unresolved'; Files = @() } }
    if (Test-ReparsePath $RootPath) { return @{ Status = 'unseen'; Files = @() } }
    try {
        $files = [System.Collections.Generic.List[string]]::new()
        $stack = [System.Collections.Generic.Stack[string]]::new()
        $stack.Push((ConvertTo-ExtendedPath $RootPath))
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
                $attr = [IO.File]::GetAttributes($child)
                if ($attr -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($attr -band [IO.FileAttributes]::Directory) { $stack.Push($child) }
                else { $files.Add((ConvertFrom-ExtendedPath $child)) }
            }
        }
        return @{ Status = 'ok'; Files = @($files) }
    }
    catch {
        return @{ Status = 'unseen'; Files = @() }
    }
}
