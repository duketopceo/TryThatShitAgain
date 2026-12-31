param([string]$StoreRoot)

Set-StrictMode -Version Latest

function Initialize-WatchCollectorNative {
    if ('WatchCollectorNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public struct WatchAuditInformation {
    public Guid AuditSubCategoryGuid;
    public uint AuditingInformation;
}
public struct WatchFileInfo {
    public uint FileAttributes;
    public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
    public uint VolumeSerialNumber;
    public uint FileSizeHigh;
    public uint FileSizeLow;
    public uint NumberOfLinks;
    public uint FileIndexHigh;
    public uint FileIndexLow;
}
[StructLayout(LayoutKind.Sequential)]
public struct WatchUnicodeString {
    public ushort Length;
    public ushort MaximumLength;
    public IntPtr Buffer;
}
[StructLayout(LayoutKind.Sequential)]
public struct WatchObjectAttributes {
    public int Length;
    public IntPtr RootDirectory;
    public IntPtr ObjectName;
    public uint Attributes;
    public IntPtr SecurityDescriptor;
    public IntPtr SecurityQualityOfService;
}
[StructLayout(LayoutKind.Sequential)]
public struct WatchIoStatus {
    public IntPtr Status;
    public IntPtr Information;
}
public static class WatchCollectorNative {
    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(out IntPtr FileHandle, uint DesiredAccess, ref WatchObjectAttributes ObjectAttributes, out WatchIoStatus IoStatusBlock, IntPtr AllocationSize, uint FileAttributes, uint ShareAccess, uint CreateDisposition, uint CreateOptions, IntPtr EaBuffer, uint EaLength);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr templateFile);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(IntPtr handle, byte[] buffer, uint count, out uint written, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(IntPtr handle, out WatchFileInfo info);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool LookupPrivilegeValue(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref WatchTokenPrivileges state, uint length, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AuditQuerySystemPolicy(Guid[] guids, uint count, out IntPtr policy);
    [DllImport("advapi32.dll")]
    static extern void AuditFree(IntPtr buffer);

    const uint FileAppendData = 4;
    const uint FileShareRead = 1;
    const uint OpenAlways = 4;
    const uint OpenExisting = 3;
    const uint ReparseAndBackup = 0x02200000;
    const uint ReparsePoint = 0x400;
    const uint FileReadAttributesAccess = 0xA0;
    const uint FileShareAll = 7;
    const uint FileOpenDisposition = 1;
    const uint FileOpenIfDisposition = 3;
    const uint FileDirectoryFile = 0x1;
    const uint FileNonDirectoryFile = 0x40;
    const uint FileOpenReparsePoint = 0x00200000;
    const uint FileOpenForBackupIntent = 0x00400000;
    const uint ObjCaseInsensitive = 0x40;

    static IntPtr OpenRelative(IntPtr root, string name, uint access, uint share, uint disposition, uint options, out int status) {
        IntPtr buffer = Marshal.StringToHGlobalUni(name);
        IntPtr nameBlock = IntPtr.Zero;
        try {
            WatchUnicodeString us = new WatchUnicodeString();
            us.Length = (ushort)(name.Length * 2);
            us.MaximumLength = (ushort)((name.Length + 1) * 2);
            us.Buffer = buffer;
            nameBlock = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WatchUnicodeString)));
            Marshal.StructureToPtr(us, nameBlock, false);
            WatchObjectAttributes oa = new WatchObjectAttributes();
            oa.Length = Marshal.SizeOf(typeof(WatchObjectAttributes));
            oa.RootDirectory = root;
            oa.ObjectName = nameBlock;
            oa.Attributes = ObjCaseInsensitive;
            WatchIoStatus ios;
            IntPtr handle;
            status = NtCreateFile(out handle, access, ref oa, out ios, IntPtr.Zero, 0, share, disposition, options, IntPtr.Zero, 0);
            if (status < 0) return new IntPtr(-1);
            return handle;
        }
        finally {
            if (nameBlock != IntPtr.Zero) Marshal.FreeHGlobal(nameBlock);
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static IntPtr OpenRoot(string drive, out int status) {
        return OpenRelative(IntPtr.Zero, "\\??\\" + drive, 0x80, FileShareAll, FileOpenDisposition, FileDirectoryFile | FileOpenReparsePoint, out status);
    }

    public static IntPtr OpenChildDirectory(IntPtr parent, string name, out int status) {
        return OpenRelative(parent, name, FileReadAttributesAccess, FileShareAll, FileOpenDisposition, FileDirectoryFile | FileOpenReparsePoint, out status);
    }

    public static IntPtr OpenNoteChild(IntPtr parent, string name, out int status) {
        return OpenRelative(parent, name, FileAppendData | FileReadAttributesAccess | 0x100000, FileShareRead, FileOpenIfDisposition, FileNonDirectoryFile | FileOpenReparsePoint | 0x20, out status);
    }

    public static IntPtr OpenForAppend(string path) {
        return CreateFileW(path, FileAppendData, FileShareRead, IntPtr.Zero, OpenAlways, ReparseAndBackup, IntPtr.Zero);
    }
    public static IntPtr OpenExistingPath(string path) {
        return CreateFileW(path, 0, FileShareRead, IntPtr.Zero, OpenExisting, ReparseAndBackup, IntPtr.Zero);
    }
    public static bool IsReparse(IntPtr handle) {
        WatchFileInfo info;
        if (!GetFileInformationByHandle(handle, out info)) return true;
        return (info.FileAttributes & ReparsePoint) == ReparsePoint;
    }
    public static void Close(IntPtr handle) { CloseHandle(handle); }
    public static bool Append(IntPtr handle, byte[] bytes) {
        uint written;
        return WriteFile(handle, bytes, (uint)bytes.Length, out written, IntPtr.Zero) && written == bytes.Length;
    }
    public static bool DisableSecurityPrivilege() {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return false;
        long luid;
        if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out luid)) { CloseHandle(token); return false; }
        WatchTokenPrivileges state = new WatchTokenPrivileges();
        state.Count = 1;
        state.Luid = luid;
        state.Attributes = 0;
        bool ok = AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
        int error = Marshal.GetLastWin32Error();
        CloseHandle(token);
        return ok && error == 0;
    }
    public static int QueryRegistryAudit() {
        Guid guid = new Guid("0cce921e-69ae-11d9-bed3-505054503030");
        IntPtr buffer;
        if (!AuditQuerySystemPolicy(new Guid[] { guid }, 1, out buffer) || buffer == IntPtr.Zero) return -1;
        try {
            object raw = Marshal.PtrToStructure(buffer, typeof(WatchAuditInformation));
            return (int)((WatchAuditInformation)raw).AuditingInformation;
        }
        finally { AuditFree(buffer); }
    }
}
[StructLayout(LayoutKind.Sequential, Pack = 4)]
public struct WatchTokenPrivileges {
    public uint Count;
    public long Luid;
    public uint Attributes;
}
'@
}

function ConvertTo-UtcTime {
    param($Value)
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [datetimekind]::Utc) { return $Value }
        if ($Value.Kind -eq [datetimekind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [datetimekind]::Utc)
    }
    return [datetimeoffset]::Parse([string]$Value).UtcDateTime
}

function ConvertTo-ImageIdentity {
    param([string]$Path)
    $parts = @($Path -split '\\')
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

function Read-Watch4663 {
    param([string]$Xml)
    $doc = [xml]$Xml
    $event = $doc.Event
    $data = @{}
    foreach ($node in @($event.EventData.Data)) {
        $data[[string]$node.Name] = [string]$node.InnerText
    }
    $timeText = [string]$event.System.TimeCreated.SystemTime
    return @{
        Id = [int]$event.System.EventID
        Time = [datetimeoffset]::Parse($timeText).UtcDateTime
        ObjectType = [string]$data['ObjectType']
        ObjectName = [string]$data['ObjectName']
        AccessMask = [string]$data['AccessMask']
        ProcessName = [string]$data['ProcessName']
    }
}

function Test-QueryValueMask {
    param([string]$Mask)
    if ([string]::IsNullOrWhiteSpace($Mask)) { return $false }
    $text = $Mask.Trim()
    $value = 0
    if ($text.StartsWith('0x') -or $text.StartsWith('0X')) { $value = [Convert]::ToInt32($text.Substring(2), 16) }
    else { $value = [Convert]::ToInt32($text) }
    return (($value -band 1) -eq 1)
}

function Test-CryptographyObjectName {
    param([string]$Name)
    $known = @(
        'HKLM\SOFTWARE\Microsoft\Cryptography',
        '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography'
    )
    foreach ($item in $known) {
        if ($Name -eq $item) { return $true }
    }
    return $false
}

function Read-WatchBaselines {
    param([string]$StoreRoot)
    $dir = Join-Path $StoreRoot 'baselines'
    $rows = @()
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    foreach ($file in @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -File)) {
        try {
            $row = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
        }
        catch {
            continue
        }
        if ($null -ne $row) { $rows += $row }
    }
    return @($rows)
}

function Find-WatchBaseline {
    param($Baselines, [string]$Identity)
    foreach ($row in @($Baselines)) {
        $names = @($row.PSObject.Properties.Name)
        if ($names -notcontains 'rootPath' -or [string]::IsNullOrWhiteSpace([string]$row.rootPath)) { continue }
        $root = [string]$row.rootPath
        $isFile = $false
        if ($names -contains 'rootIsFile') { $isFile = [bool]$row.rootIsFile }
        if ($isFile) {
            if ($Identity.Equals($root, [StringComparison]::OrdinalIgnoreCase)) { return $row }
        }
        else {
            $prefix = $root.TrimEnd('\') + '\'
            if ($Identity.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $row }
        }
    }
    return $null
}

function Test-WatchPolicyReady {
    param($Policy)
    if ($null -eq $Policy) {
        Initialize-WatchCollectorNative
        $bits = [WatchCollectorNative]::QueryRegistryAudit()
        if ($bits -lt 0) { return $false }
        return (($bits -band 1) -eq 1 -and ($bits -band 2) -eq 0)
    }
    return ([bool]$Policy.Success -and -not [bool]$Policy.Failure)
}

function Test-WatchAceReady {
    param($AcePresent)
    if ($null -ne $AcePresent) { return [bool]$AcePresent }
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $key = $base.OpenSubKey('SOFTWARE\Microsoft\Cryptography', [Security.AccessControl.RegistryRights]::ReadPermissions)
        if ($null -eq $key) { return $false }
        $acl = $key.GetAccessControl([Security.AccessControl.AccessControlSections]::Audit)
        foreach ($ace in @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
            $rights = [int]$ace.RegistryRights
            $success = $ace.AuditFlags.HasFlag([System.Security.AccessControl.AuditFlags]::Success)
            $inherited = [int]$ace.InheritanceFlags -ne 0 -or [int]$ace.PropagationFlags -ne 0
            $query = [int][Security.AccessControl.RegistryRights]::QueryValues
            if ($success -and -not $inherited -and (($rights -band $query) -eq $query)) { return $true }
        }
        return $false
    }
    catch { return $false }
}

function Open-WatchNoteHandle {
    param([string]$Path)
    Initialize-WatchCollectorNative
    $full = [IO.Path]::GetFullPath($Path)
    $parent = Split-Path -Parent $full
    if ([string]::IsNullOrWhiteSpace($parent)) { throw [IO.IOException]::new('the note path has no parent folder') }
    if ($parent.Length -lt 3 -or $parent[1] -ne ':') { throw [IO.IOException]::new("the note folder must be on a drive path: $parent") }
    if (-not (Test-Path -LiteralPath $parent)) { throw [IO.IOException]::new("the note folder is missing: $parent") }
    $driveRoot = $parent.Substring(0, 3)
    $parts = @($parent.Substring(3) -split '\\' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $leaf = Split-Path -Leaf $full
    $parents = New-Object System.Collections.Generic.List[IntPtr]
    $file = [IntPtr]::Zero
    $failed = [IntPtr]::new(-1)
    try {
        $status = 0
        $current = [WatchCollectorNative]::OpenRoot($driveRoot, [ref]$status)
        if ($current -eq $failed -or $current -eq [IntPtr]::Zero) {
            throw [IO.IOException]::new("cannot open the note drive $driveRoot (ntstatus 0x$($status.ToString('x8')))")
        }
        $parents.Add($current)
        if ([WatchCollectorNative]::IsReparse($current)) { return [IntPtr]::Zero }
        foreach ($part in $parts) {
            $next = [WatchCollectorNative]::OpenChildDirectory($current, $part, [ref]$status)
            if ($next -eq $failed -or $next -eq [IntPtr]::Zero) {
                throw [IO.IOException]::new("cannot open the note folder $part (ntstatus 0x$($status.ToString('x8')))")
            }
            $parents.Add($next)
            if ([WatchCollectorNative]::IsReparse($next)) { return [IntPtr]::Zero }
            $current = $next
        }
        $file = [WatchCollectorNative]::OpenNoteChild($current, $leaf, [ref]$status)
        if ($file -eq $failed -or $file -eq [IntPtr]::Zero) {
            throw [IO.IOException]::new("cannot open the note file $full for append (ntstatus 0x$($status.ToString('x8')))")
        }
        if ([WatchCollectorNative]::IsReparse($file)) { return [IntPtr]::Zero }
        $handle = $file
        $file = [IntPtr]::Zero
        return $handle
    }
    finally {
        if ($file -ne [IntPtr]::Zero -and $file -ne $failed) { [WatchCollectorNative]::Close($file) }
        foreach ($dir in $parents) { [WatchCollectorNative]::Close($dir) }
    }
}

function Add-WatchCollectorLine {
    param([IntPtr]$Handle, $Record)
    foreach ($prop in $Record.GetEnumerator()) {
        if ($null -ne $prop.Value -and [string]$prop.Value -match "[\r\n]") { return $false }
    }
    $json = ($Record | ConvertTo-Json -Compress -Depth 6) + "`n"
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    return [WatchCollectorNative]::Append($Handle, $bytes)
}

function Write-WatchCollectorRecord {
    param([IntPtr]$Handle, $Record)
    if (-not (Add-WatchCollectorLine $Handle $Record)) { throw [IO.IOException]::new('the collector note could not be appended') }
}

function Invoke-WatchCollector {
    param(
        [string]$StoreRoot,
        [string]$NotePath,
        [string[]]$EventXml,
        $Policy,
        $AcePresent,
        [hashtable]$Coverage,
        [int]$FloodThreshold = 100,
        $DropPrivilege,
        $BeforeNoteOpen
    )
    if ([string]::IsNullOrWhiteSpace($NotePath)) { $NotePath = Join-Path $StoreRoot 'alerts\alerts.jsonl' }
    $ready = (Test-WatchPolicyReady $Policy) -and (Test-WatchAceReady $AcePresent)
    if ($null -ne $DropPrivilege) { & $DropPrivilege }
    else {
        Initialize-WatchCollectorNative
        if (-not [WatchCollectorNative]::DisableSecurityPrivilege()) { return }
    }
    $baselines = @(Read-WatchBaselines $StoreRoot)
    $candidates = @()
    $gap = $false
    foreach ($xml in @($EventXml)) {
        try {
            if ([string]::IsNullOrWhiteSpace($xml)) { continue }
            $event = Read-Watch4663 $xml
            if ($event.Id -ne 4663) { continue }
            if ($event.ObjectType -ne 'Key') { continue }
            if (-not (Test-CryptographyObjectName $event.ObjectName)) { continue }
            if (-not (Test-QueryValueMask $event.AccessMask)) { continue }
            $identity = ConvertTo-ImageIdentity $event.ProcessName
            if ($identity -match "[\r\n]") { continue }
            $baseline = Find-WatchBaseline $baselines $identity
            if ($null -eq $baseline) { continue }
            $names = @($baseline.PSObject.Properties.Name)
            if ($names -notcontains 'versionChangedAt' -or [string]::IsNullOrWhiteSpace([string]$baseline.versionChangedAt)) { continue }
            if ($names -notcontains 'versionWindowStart' -or [string]::IsNullOrWhiteSpace([string]$baseline.versionWindowStart)) { continue }
            $start = ConvertTo-UtcTime $baseline.versionWindowStart
            $opened = ConvertTo-UtcTime $baseline.versionChangedAt
            $end = $opened.AddMinutes(60)
            if ($event.Time -lt $start -or $event.Time -gt $end) { continue }
            $cover = $null
            if ($null -ne $Coverage -and $Coverage.ContainsKey($identity)) { $cover = $Coverage[$identity] }
            if ($null -eq $cover -or [int]$cover.Days -lt 7 -or [bool]$cover.PriorQuery) { continue }
            $down = $false
            if ($cover.ContainsKey('DownFrom') -and $null -ne $cover.DownFrom) {
                $downFrom = ConvertTo-UtcTime $cover.DownFrom
                $downTo = ConvertTo-UtcTime $cover.DownTo
                if ($event.Time -ge $downFrom -and $event.Time -le $downTo) { $down = $true }
            }
            if ($down -or [bool]$cover.Gap) { $gap = $true; continue }
            $candidates += @{
                product = [string]$baseline.product
                path = $identity
                text = 'Cryptography value query. The coverage does not prove the program launched.'
            }
        }
        catch {
            continue
        }
    }
    if ($null -ne $BeforeNoteOpen) { & $BeforeNoteOpen }
    $handle = Open-WatchNoteHandle $NotePath
    if ($handle -eq [IntPtr]::Zero) { return }
    try {
        if (-not $ready) {
            Write-WatchCollectorRecord $handle @{ type = 'status'; text = 'signal is off' }
            return
        }
        if ($gap -and $candidates.Count -eq 0) {
            Write-WatchCollectorRecord $handle @{ type = 'status'; text = 'signal is off' }
            return
        }
        if ($candidates.Count -gt $FloodThreshold) {
            $first = $candidates[0]
            Write-WatchCollectorRecord $handle @{ type = 'hit'; product = $first.product; path = $first.path; text = $first.text }
            Write-WatchCollectorRecord $handle @{ type = 'status'; text = 'volume stopped' }
            return
        }
        foreach ($candidate in @($candidates)) {
            Write-WatchCollectorRecord $handle @{ type = 'hit'; product = $candidate.product; path = $candidate.path; text = $candidate.text }
        }
    }
    finally {
        [WatchCollectorNative]::Close($handle)
    }
}

if ($MyInvocation.InvocationName -ne '.' -and -not [string]::IsNullOrWhiteSpace($StoreRoot)) {
    Invoke-WatchCollector -StoreRoot $StoreRoot
}
