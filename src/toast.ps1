param([string]$XmlPath)

Set-StrictMode -Version Latest

$script:WatchToastAppId = 'Kimba.CodingAppWatch'

function New-WatchToastXml {
    param([string]$Product, [string]$Path, [string[]]$Literals)
    $title = [Security.SecurityElement]::Escape('Coding App Watch')
    $detail = [Security.SecurityElement]::Escape(@($Product, $Path, ($Literals -join ' ')) -join ' ')
    return "<toast><visual><binding template=`"ToastText02`"><text id=`"1`">$title</text><text id=`"2`">$detail</text></binding></visual></toast>"
}

function Get-WatchToastProcessStart {
    param([string]$XmlPath, [string]$HelperPath)
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    return @{
        FileName = $exe
        Arguments = @('-Version', '5.1', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-File', $HelperPath, '-XmlPath', $XmlPath)
    }
}

function Set-WatchShortcutAppId {
    param([string]$ShortcutPath, [string]$AppId)
    if (-not ('WatchShortcutAppId' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IWatchPropertyStore {
    void GetCount(out uint cProps);
    void GetAt(uint iProp, out WatchPropertyKey pkey);
    void GetValue(ref WatchPropertyKey key, out WatchPropVariant pv);
    void SetValue(ref WatchPropertyKey key, ref WatchPropVariant pv);
    void Commit();
}
[StructLayout(LayoutKind.Sequential)]
public struct WatchPropertyKey { public Guid fmtid; public uint pid; }
[StructLayout(LayoutKind.Explicit)]
public struct WatchPropVariant {
    [FieldOffset(0)] public ushort vt;
    [FieldOffset(8)] public IntPtr pointer;
}
public static class WatchShortcutAppId {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHGetPropertyStoreFromParsingName(string path, IntPtr bind, uint flags, ref Guid iid, out IWatchPropertyStore store);
    public static void Set(string path, string appId) {
        Guid iid = typeof(IWatchPropertyStore).GUID;
        IWatchPropertyStore store;
        int hr = SHGetPropertyStoreFromParsingName(path, IntPtr.Zero, 2, ref iid, out store);
        if (hr != 0) throw new System.ComponentModel.Win32Exception(hr);
        WatchPropertyKey key = new WatchPropertyKey();
        key.fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
        key.pid = 5;
        WatchPropVariant value = new WatchPropVariant();
        value.vt = 31;
        value.pointer = Marshal.StringToCoTaskMemUni(appId);
        try {
            store.SetValue(ref key, ref value);
            store.Commit();
        }
        finally {
            Marshal.FreeCoTaskMem(value.pointer);
            Marshal.ReleaseComObject(store);
        }
    }
}
'@
    }
    [WatchShortcutAppId]::Set($ShortcutPath, $AppId)
}

function New-WatchToastShortcut {
    param([string]$ProgramsDirectory, [string[]]$WatchRoots)
    if ([string]::IsNullOrWhiteSpace($ProgramsDirectory)) { return $false }
    foreach ($root in @($WatchRoots)) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        if (Test-StoreOverlapsRoot -StoreRoot $ProgramsDirectory -RootPath $root -IsFile:$false) { return $false }
    }
    New-Item -ItemType Directory -Force -Path $ProgramsDirectory | Out-Null
    $path = Join-Path $ProgramsDirectory 'Coding App Watch.lnk'
    if (Test-Path -LiteralPath $path) { return $true }
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $link.Arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -Command "exit 0"'
    $link.Description = 'Coding App Watch'
    $link.Save()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link)
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    Set-WatchShortcutAppId -ShortcutPath $path -AppId $script:WatchToastAppId
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    return $true
}

function Get-WatchNoteField {
    param($Note, [string]$Name)
    if ($null -eq $Note) { return '' }
    if (@($Note.PSObject.Properties.Name) -notcontains $Name) { return '' }
    $value = $Note.$Name
    if ($null -eq $value) { return '' }
    return [string]$value
}

function Invoke-WatchHitToasts {
    param(
        [string]$StoreRoot,
        [string[]]$WatchRoots,
        [string]$ProgramsDirectory,
        $Launcher,
        [bool]$Elevated
    )
    $notes = @(Get-WatchNotes $StoreRoot)
    $done = @{}
    foreach ($note in $notes) {
        if ((Get-WatchNoteField $note 'type') -ne 'toast') { continue }
        $done[((Get-WatchNoteField $note 'hitTime') + '|' + (Get-WatchNoteField $note 'path'))] = $true
    }
    $shortcutReady = $false
    foreach ($note in $notes) {
        if ((Get-WatchNoteField $note 'type') -ne 'hit') { continue }
        $hitTime = Get-WatchNoteField $note 'time'
        $hitPath = Get-WatchNoteField $note 'path'
        $key = $hitTime + '|' + $hitPath
        if ($done.ContainsKey($key)) { continue }
        $shown = $false
        if (-not $Elevated) {
            try {
                if (-not $shortcutReady) {
                    $shortcutReady = New-WatchToastShortcut -ProgramsDirectory $ProgramsDirectory -WatchRoots $WatchRoots
                }
                if ($shortcutReady) {
                    $code = & $Launcher $note
                    if ([int]$code -eq 0) { $shown = $true }
                }
            }
            catch {
                $shown = $false
            }
        }
        try {
            Add-WatchNote -StoreRoot $StoreRoot -Record @{
                type = 'toast'
                time = (Get-Date).ToString('o')
                hitTime = $hitTime
                path = $hitPath
                result = $(if ($shown) { 'shown' } else { 'toast not shown' })
            }
        }
        catch { }
        $done[$key] = $true
    }
}

function Show-WatchToast {
    param([string]$XmlPath)
    $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $document = New-Object Windows.Data.Xml.Dom.XmlDocument
    $document.LoadXml([IO.File]::ReadAllText($XmlPath))
    $toast = [Windows.UI.Notifications.ToastNotification]::new($document)
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($script:WatchToastAppId)
    $notifier.Show($toast)
}

if ($MyInvocation.InvocationName -ne '.' -and -not [string]::IsNullOrWhiteSpace($XmlPath)) {
    Show-WatchToast -XmlPath $XmlPath
}
