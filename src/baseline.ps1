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
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
public sealed class WatchAsarEntry {
    public string Key;
    public string Name;
    public long Length;
    public string Sha256;
    public double Entropy;
    public string Marker;
    public string StringScan;
    public string[] Literals;
    public string[] NewLiterals;
    public bool Hit;
    public bool Log;
}
public sealed class WatchDigest {
    public long Length;
    public string Sha256;
    public double Entropy;
    public byte[] Bytes;
    public bool Truncated;
}
public sealed class WatchFileProbe {
    public string Key;
    public string Name;
    public long Length;
    public string Sha256;
    public double Entropy;
    public string Marker;
    public bool TextLike;
    public bool ExtensionHit;
    public bool Truncated;
    public bool IsAsar;
    public string[] Literals;
    public byte[] Bytes;
}
public static class WatchScanNative {
    static readonly string[] ProbeLiterals = new string[] { "wasm", "WebAssembly", "MachineGuid", "Win32_BIOS", "Tbsi_", "GetAsyncKeyState", "BitLocker", "SecurityCenter2" };
    static bool IsTextExtension(string ext) {
        return ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".json" || ext == ".html";
    }
    static bool IsPayloadExtension(string ext) {
        return ext == ".bin" || ext == ".wasm" || ext == ".node" || ext == ".dll" || ext == ".exe";
    }
    static bool KeepAllExtension(string ext) {
        return ext == ".asar" || IsTextExtension(ext);
    }
    public static string KeyFor(string rootPath, bool rootIsFile, string filePath) {
        if (rootIsFile) return Path.GetFileName(filePath);
        string root = rootPath.TrimEnd('\\');
        string rel = filePath.Substring(root.Length).TrimStart('\\');
        string[] parts = rel.Split('\\');
        StringBuilder sb = new StringBuilder();
        bool removed = false;
        int last = parts.Length - 1;
        for (int i = 0; i < parts.Length; i++) {
            if (!removed && i < last && parts[i].StartsWith("app-", StringComparison.OrdinalIgnoreCase)) { removed = true; continue; }
            if (sb.Length > 0) sb.Append('\\');
            sb.Append(parts[i]);
        }
        return sb.ToString();
    }
    static string ToExtended(string path) {
        if (path.StartsWith("\\\\?\\")) return path;
        if (path.StartsWith("\\\\")) return "\\\\?\\UNC\\" + path.Substring(2);
        return "\\\\?\\" + path;
    }
    static string FromExtended(string path) {
        if (path.StartsWith("\\\\?\\UNC\\")) return "\\\\" + path.Substring(8);
        if (path.StartsWith("\\\\?\\")) return path.Substring(4);
        return path;
    }
    public static string[] Inventory(string rootPath) {
        System.Collections.Generic.List<string> files = new System.Collections.Generic.List<string>();
        System.Collections.Generic.Stack<string> stack = new System.Collections.Generic.Stack<string>();
        stack.Push(ToExtended(Path.GetFullPath(rootPath)));
        while (stack.Count > 0) {
            string dir = stack.Pop();
            foreach (string child in Directory.EnumerateFileSystemEntries(dir)) {
                FileAttributes attr = File.GetAttributes(child);
                if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                if ((attr & FileAttributes.Directory) != 0) { stack.Push(child); }
                else { files.Add(FromExtended(child)); }
            }
        }
        return files.ToArray();
    }
    public static WatchFileProbe ProbeOne(string rootPath, bool rootIsFile, string filePath, long cap) {
        try {
            string key = KeyFor(rootPath, rootIsFile, filePath);
            string ext = Path.GetExtension(key);
            ext = (ext == null ? "" : ext.ToLowerInvariant());
            bool isAsar = ext == ".asar";
            WatchDigest d = Digest(filePath, cap, KeepAllExtension(ext));
            if (d == null) return null;
            WatchFileProbe p = new WatchFileProbe();
            p.Key = key;
            p.Name = key;
            p.Length = d.Length;
            p.Sha256 = d.Sha256;
            p.Entropy = d.Entropy;
            p.Truncated = d.Truncated;
            p.IsAsar = isAsar;
            byte[] bytes = d.Bytes;
            if (isAsar) p.Bytes = bytes;
            string marker = null;
            if (ExcludedExtension(key)) marker = "excluded";
            else if (bytes != null && bytes.Length >= 4 && ExcludedMagic(bytes)) marker = "excluded";
            p.Marker = marker;
            bool textLike = IsTextExtension(ext) && bytes != null && IsText(bytes);
            p.TextLike = textLike;
            p.ExtensionHit = IsPayloadExtension(ext);
            System.Collections.Generic.List<string> lits = new System.Collections.Generic.List<string>();
            if (textLike) {
                string text = Encoding.UTF8.GetString(bytes);
                for (int i = 0; i < ProbeLiterals.Length; i++) {
                    if (text.Contains(ProbeLiterals[i])) lits.Add(ProbeLiterals[i]);
                }
            }
            p.Literals = lits.ToArray();
            return p;
        }
        catch {
            return null;
        }
    }
    public static WatchFileProbe[] ProbeFiles(string rootPath, bool rootIsFile, string[] paths, long cap) {
        WatchFileProbe[] result = new WatchFileProbe[paths.Length];
        if (paths.Length < 64) {
            for (int i = 0; i < paths.Length; i++) {
                result[i] = ProbeOne(rootPath, rootIsFile, paths[i], cap);
            }
            return result;
        }
        int workers = Math.Min(Environment.ProcessorCount, 8);
        System.Threading.Tasks.Parallel.For(0, paths.Length, new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = workers }, delegate(int i) {
            result[i] = ProbeOne(rootPath, rootIsFile, paths[i], cap);
        });
        return result;
    }
    sealed class AsarJson {
        readonly string s;
        int i;
        public AsarJson(string text) { s = text; i = 0; }
        public object Parse() { Skip(); return Value(); }
        void Skip() {
            while (i < s.Length) {
                char c = s[i];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
                break;
            }
        }
        Exception Bad() { return new FormatException("bad asar header"); }
        object Value() {
            Skip();
            if (i >= s.Length) throw Bad();
            char c = s[i];
            if (c == '{') return Obj();
            if (c == '[') return Arr();
            if (c == '"') return Str();
            if (c == 't') { Expect("true"); return true; }
            if (c == 'f') { Expect("false"); return false; }
            if (c == 'n') { Expect("null"); return null; }
            return Num();
        }
        void Expect(string lit) {
            if (i + lit.Length > s.Length || string.CompareOrdinal(s, i, lit, 0, lit.Length) != 0) throw Bad();
            i += lit.Length;
        }
        Dictionary<string, object> Obj() {
            Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.Ordinal);
            i++;
            Skip();
            if (i < s.Length && s[i] == '}') { i++; return d; }
            while (true) {
                Skip();
                if (i >= s.Length || s[i] != '"') throw Bad();
                string key = Str();
                Skip();
                if (i >= s.Length || s[i] != ':') throw Bad();
                i++;
                object v = Value();
                d[key] = v;
                Skip();
                if (i >= s.Length) throw Bad();
                if (s[i] == ',') { i++; continue; }
                if (s[i] == '}') { i++; return d; }
                throw Bad();
            }
        }
        List<object> Arr() {
            List<object> list = new List<object>();
            i++;
            Skip();
            if (i < s.Length && s[i] == ']') { i++; return list; }
            while (true) {
                list.Add(Value());
                Skip();
                if (i >= s.Length) throw Bad();
                if (s[i] == ',') { i++; continue; }
                if (s[i] == ']') { i++; return list; }
                throw Bad();
            }
        }
        string Str() {
            StringBuilder sb = new StringBuilder();
            i++;
            while (i < s.Length) {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw Bad();
                char e = s[i++];
                switch (e) {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) throw Bad();
                        sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16));
                        i += 4;
                        break;
                    default: throw Bad();
                }
            }
            throw Bad();
        }
        object Num() {
            int start = i;
            if (i < s.Length && (s[i] == '-' || s[i] == '+')) i++;
            while (i < s.Length) {
                char c = s[i];
                if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') { i++; continue; }
                break;
            }
            if (i == start) throw Bad();
            double d;
            if (!double.TryParse(s.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) throw Bad();
            return d;
        }
    }
    sealed class AsarPrior {
        public bool Known;
        public string Hash;
        public string[] Literals;
    }
    static long AsarNumber(object v) {
        if (v == null) throw new FormatException("number");
        if (v is double) {
            double d = (double)v;
            if (double.IsNaN(d) || double.IsInfinity(d)) throw new FormatException("number");
            return (long)Math.Truncate(d);
        }
        string str = v as string;
        if (str == null) throw new FormatException("number");
        long n;
        if (!long.TryParse(str.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) throw new FormatException("number");
        return n;
    }
    static string[] PriorLiterals(IDictionary prior) {
        if (prior == null) return new string[0];
        object val = prior["literals"];
        if (val == null) return new string[0];
        string one = val as string;
        if (one != null) return new string[] { one };
        IEnumerable en = val as IEnumerable;
        if (en == null) return new string[0];
        List<string> list = new List<string>();
        foreach (object o in en) { if (o != null) list.Add(o.ToString()); }
        return list.ToArray();
    }
    static void WalkAsarFiles(object node, string prefix, byte[] bytes, long dataAt, string keyPrefix, IDictionary prior, Dictionary<string, AsarPrior> emitted, bool firstRootScan, List<WatchAsarEntry> results) {
        Dictionary<string, object> files = node as Dictionary<string, object>;
        if (files == null) return;
        foreach (KeyValuePair<string, object> kv in files) {
            string name = prefix.Length > 0 ? prefix + "/" + kv.Key : kv.Key;
            Dictionary<string, object> value = kv.Value as Dictionary<string, object>;
            if (value == null) continue;
            if (value.ContainsKey("files")) {
                WalkAsarFiles(value["files"], name, bytes, dataAt, keyPrefix, prior, emitted, firstRootScan, results);
                continue;
            }
            object sizeObj, offsetObj;
            if (!value.TryGetValue("size", out sizeObj) || !value.TryGetValue("offset", out offsetObj)) continue;
            if (sizeObj == null || offsetObj == null) continue;
            long size = AsarNumber(sizeObj);
            long offset = AsarNumber(offsetObj);
            if (size < 0 || offset < 0) throw new FormatException("negative asar bounds");
            if (dataAt + offset + size > (long)bytes.Length) throw new FormatException("asar entry out of bounds");
            byte[] slice = new byte[size];
            Array.Copy(bytes, dataAt + offset, slice, 0, size);
            results.Add(ClassifyAsarEntry(keyPrefix, name, slice, prior, emitted, firstRootScan));
        }
    }
    static WatchAsarEntry ClassifyAsarEntry(string keyPrefix, string name, byte[] bytes, IDictionary prior, Dictionary<string, AsarPrior> emitted, bool firstRootScan) {
        string key = keyPrefix + "\\" + name.Replace('/', '\\');
        string ext = Path.GetExtension(name);
        ext = (ext == null ? "" : ext.ToLowerInvariant());
        string marker = null;
        if (ExcludedExtension(name)) marker = "excluded";
        else if (bytes.Length >= 4 && ExcludedMagic(bytes)) marker = "excluded";
        bool textLike = IsText(bytes);
        string stringScan = textLike ? "text" : "not-string-scannable";
        List<string> lits = new List<string>();
        if (textLike) {
            string text = Encoding.UTF8.GetString(bytes);
            for (int i = 0; i < ProbeLiterals.Length; i++) {
                if (text.Contains(ProbeLiterals[i])) lits.Add(ProbeLiterals[i]);
            }
        }
        double entropy = Entropy(bytes);
        string hash = Sha256Hex(bytes);
        AsarPrior ap = null;
        if (emitted.TryGetValue(key, out ap)) { }
        else if (prior != null && prior.Contains(key)) {
            object p = prior[key];
            if (p != null) {
                ap = new AsarPrior();
                ap.Literals = new string[0];
                IDictionary pd = p as IDictionary;
                if (pd != null) {
                    object st = pd["state"];
                    string state = st == null ? "" : st.ToString();
                    object sh = pd["sha256"];
                    string sha = sh == null ? null : sh.ToString();
                    bool hasSha = sha != null && !string.IsNullOrEmpty(sha) && sha.Trim().Length > 0;
                    if (string.Equals(state, "baselined", StringComparison.OrdinalIgnoreCase) && hasSha) {
                        ap.Known = true;
                        ap.Hash = sha;
                        ap.Literals = PriorLiterals(pd);
                    }
                }
            }
        }
        bool known = ap != null && ap.Known;
        string priorHash = known ? ap.Hash : null;
        string[] already = known ? ap.Literals : new string[0];
        List<string> newLits = new List<string>();
        for (int i = 0; i < lits.Count; i++) {
            bool found = false;
            for (int j = 0; j < already.Length; j++) {
                if (string.Equals(already[j], lits[i], StringComparison.OrdinalIgnoreCase)) { found = true; break; }
            }
            if (!found) newLits.Add(lits[i]);
        }
        bool entropyHit = bytes.Length >= 256 && entropy >= 7.2;
        bool absent = ap == null;
        bool extensionHit = IsPayloadExtension(ext);
        bool hit = false;
        bool log = false;
        if (!firstRootScan && marker != "excluded") {
            if (absent && (extensionHit || entropyHit)) hit = true;
            else if ((absent || known) && newLits.Count > 0) hit = true;
            else if (known && priorHash != null && !string.Equals(priorHash, hash, StringComparison.OrdinalIgnoreCase) && newLits.Count == 0) log = true;
        }
        List<string> stored = new List<string>();
        for (int i = 0; i < already.Length; i++) stored.Add(already[i]);
        for (int i = 0; i < newLits.Count; i++) stored.Add(newLits[i]);
        WatchAsarEntry r = new WatchAsarEntry();
        r.Key = key;
        r.Name = name;
        r.Length = bytes.Length;
        r.Sha256 = hash;
        r.Entropy = entropy;
        r.Marker = marker;
        r.StringScan = stringScan;
        r.Literals = stored.ToArray();
        r.NewLiterals = newLits.ToArray();
        r.Hit = hit;
        r.Log = log;
        AsarPrior np = new AsarPrior();
        np.Known = true;
        np.Hash = hash;
        np.Literals = r.Literals;
        emitted[key] = np;
        return r;
    }
    public static WatchAsarEntry[] ProbeAsar(string keyPrefix, byte[] bytes, IDictionary prior, bool firstRootScan) {
        try {
            if (bytes == null || bytes.Length < 16) return null;
            uint headerLength = BitConverter.ToUInt32(bytes, 4);
            int headerAt = 8;
            if ((ulong)headerLength > (ulong)(bytes.Length - headerAt)) return null;
            uint stringLength = BitConverter.ToUInt32(bytes, headerAt + 4);
            int jsonAt = headerAt + 8;
            if ((ulong)stringLength > (ulong)(bytes.Length - jsonAt)) return null;
            string json = Encoding.UTF8.GetString(bytes, jsonAt, (int)stringLength);
            long dataAt = (long)headerAt + (long)headerLength;
            if (dataAt > (long)bytes.Length) return null;
            object parsed = new AsarJson(json).Parse();
            List<WatchAsarEntry> results = new List<WatchAsarEntry>();
            Dictionary<string, object> header = parsed as Dictionary<string, object>;
            if (header == null) return results.ToArray();
            object filesObj;
            if (!header.TryGetValue("files", out filesObj)) return results.ToArray();
            Dictionary<string, AsarPrior> emitted = new Dictionary<string, AsarPrior>(StringComparer.OrdinalIgnoreCase);
            WalkAsarFiles(filesObj, "", bytes, dataAt, keyPrefix, prior, emitted, firstRootScan, results);
            return results.ToArray();
        }
        catch {
            return null;
        }
    }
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
        Initialize-WatchScanNative
        $files = [WatchScanNative]::Inventory($RootPath)
        return @{ Status = 'ok'; Files = @($files) }
    }
    catch {
        return @{ Status = 'unseen'; Files = @() }
    }
}
