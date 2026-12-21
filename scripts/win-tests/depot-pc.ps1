# The driver server (depot) on a Windows PC: pairing, notify, the scheduled
# task and the app's Settings row. Needs NO admin rights and installs nothing:
#
# - mock-depot.exe (crates/sources/examples/mock-depot.rs) serves a made-up
#   newer version for this PC's first device on 127.0.0.1:8740;
# - pairing and unpairing go through detent-helper.exe in its
#   `--fake --test-unelevated` mode (no UAC, its own pipe; its depot login
#   is kept in memory), whose confirmation window this script answers
#   through UI Automation, as a person would;
# - every settings and state file is under .\out (DETENT_SETTINGS), never
#   the real %LOCALAPPDATA%\Detent;
# - per-user changes it makes (the notify task, the detent:// handler and
#   the AppUserModelId entry in HKCU) are removed again at the end unless
#   they were there before.
#
# Run it in a VISIBLE, non-elevated PowerShell window, signed in at the
# desktop (focus checks and screenshots need the foreground):
#
#   mkdir C:\detent-test\depot-pc -Force; cd C:\detent-test\depot-pc
#   scp you@build-host:detent/dist/windows/depot-pc/* .
#   Start-Process powershell -ArgumentList '-NoExit','-ExecutionPolicy','Bypass','-File','.\depot-pc.ps1'
#
# Prints PASS/FAIL per check; screenshots and outputs go to .\out.
#
# With -Link 'detent://pair?url=https://<server>&code=...' (a fresh code
# from `detent-depot pair` on your server) it pairs with that real depot
# instead of the mock, skips the declined pairing (a used code is gone),
# also lists the updates (`detent --json updates`, read-only) and, since
# the real depot may have nothing new for this PC, records rather than
# requires a notification. It unpairs at the end, which removes the device
# on the depot.

param([string]$Link = '')

$ErrorActionPreference = 'Stop'
# Started from PowerShell 7, Windows PowerShell inherits 7's module path and
# then fails to load its own modules (Get-FileHash, ScheduledTasks, ...).
if ($PSVersionTable.PSVersion.Major -lt 6) {
    $env:PSModulePath = @(
        "$([Environment]::GetFolderPath('MyDocuments'))\WindowsPowerShell\Modules",
        "$env:ProgramFiles\WindowsPowerShell\Modules",
        "$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"
    ) -join ';'
}
# Keep this file ASCII-only: Windows PowerShell 5.1 reads BOM-less files as cp1252.
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location $PSScriptRoot
$Dir = (Get-Location).Path
New-Item -ItemType Directory out -Force | Out-Null
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
$UIA = [System.Windows.Automation.AutomationElement]
$Tree = [System.Windows.Automation.TreeScope]
$failures = 0
function Check($name, $ok, $detail = '') {
    if ($ok) { Write-Host "PASS  $name  $detail" }
    else { Write-Host "FAIL  $name  $detail"; $script:failures++ }
}

Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class DW {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
}
'@
# Physical pixels for screenshots (the app is DPI aware).
[DW]::SetProcessDPIAware() | Out-Null

function Stop-Ours([string]$name) {
    Get-Process $name -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force
    Start-Sleep -Milliseconds 300
}

# Starts detent.exe in the background with its output in out\<name>.*
function Start-Detent([string]$argline, [string]$name) {
    $p = Start-Process "$Dir\detent.exe" -ArgumentList $argline -PassThru -NoNewWindow `
        -RedirectStandardOutput "out\$name.out.txt" -RedirectStandardError "out\$name.err.txt"
    [void]$p.Handle   # PowerShell 5.1 loses ExitCode unless the handle is opened early
    $p
}

function Run-Detent([string]$argline, [string]$name, [int]$seconds = 60) {
    $p = Start-Detent $argline $name
    if (-not $p.WaitForExit($seconds * 1000)) { $p.Kill(); $p.WaitForExit() }
    $out = (Get-Content "out\$name.out.txt" -Raw -ErrorAction SilentlyContinue)
    $err = (Get-Content "out\$name.err.txt" -Raw -ErrorAction SilentlyContinue)
    @{ code = $p.ExitCode; out = "$out"; err = "$err" }
}

function Sha256([string]$path) {
    $h = [Security.Cryptography.SHA256]::Create()
    $f = [IO.File]::OpenRead($path)
    try { -join ($h.ComputeHash($f) | ForEach-Object { $_.ToString('x2') }) }
    finally { $f.Dispose(); $h.Dispose() }
}

function Json($text) { try { $text | ConvertFrom-Json } catch { $null } }

# The test helper's confirmation window (only this folder's helper).
function Find-Dialog([int]$seconds = 60) {
    $deadline = (Get-Date).AddSeconds($seconds)
    $cond = New-Object System.Windows.Automation.PropertyCondition($UIA::NameProperty, 'Detent')
    do {
        foreach ($w in $UIA::RootElement.FindAll($Tree::Children, $cond)) {
            if ($w.Current.ClassName -ne '#32770') { continue }
            $owner = Get-Process -Id $w.Current.ProcessId -ErrorAction SilentlyContinue
            if ($owner -and $owner.Path -and $owner.Path.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase)) { return $w }
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    return $null
}

function Dialog-Text($w) {
    ($w.FindAll($Tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
        ForEach-Object { $_.Current.Name }) -join ' | '
}

function Shot-Rect([int]$x, [int]$y, [int]$w, [int]$h, [string]$file) {
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($x, $y, 0, 0, $bmp.Size)
    $bmp.Save("$Dir\out\$file", [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}

function Shot-Element($w, [string]$file) {
    $r = $w.Current.BoundingRectangle
    Shot-Rect ([int]$r.X) ([int]$r.Y) ([int]$r.Width) ([int]$r.Height) $file
}

# The window's own pixels (PrintWindow with PW_RENDERFULLCONTENT), so a
# window on top of it (an always-on-top one, a notification) doesn't show.
function Shot-Window([IntPtr]$h, [string]$file) {
    [DW]::SetForegroundWindow($h) | Out-Null
    Start-Sleep -Milliseconds 400
    $r = New-Object DW+RECT
    [DW]::GetWindowRect($h, [ref]$r) | Out-Null
    $w = $r.R - $r.L; $ht = $r.B - $r.T
    $bmp = New-Object System.Drawing.Bitmap $w, $ht
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [DW]::PrintWindow($h, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if ($ok) { $bmp.Save("$Dir\out\$file", [System.Drawing.Imaging.ImageFormat]::Png) }
    $g.Dispose(); $bmp.Dispose()
    if (-not $ok) { Shot-Rect $r.L $r.T $w $ht $file }
    "${w}x${ht}"
}

$AppId = 'velopack.Detent'
# Detent's notifications in the notification centre (Windows PowerShell
# only: PowerShell 7 has no WinRT projection). $null when unavailable.
function Toast-History {
    if ($PSVersionTable.PSVersion.Major -ge 6) { return $null }
    try {
        $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        @([Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory($AppId) |
            ForEach-Object { $_.Content.GetXml() })
    } catch { $null }
}

# Presses the TaskDialog button: 2 = Cancel, 100 = the helper's accept
# button. TDM_CLICK_BUTTON reaches the window only because the test helper
# runs at medium integrity like this script (UIPI drops it for the real,
# elevated helper: the protection the confirmation relies on).
function Press($w, [string]$name) {
    $id = if ($name -eq 'Cancel') { 2 } else { 100 }
    [void][DW]::SendMessageW([IntPtr]$w.Current.NativeWindowHandle, 0x466, [IntPtr]$id, [IntPtr]::Zero)
}

# Runs detent and answers each helper window with $answer until it exits.
function Run-Answering([string]$argline, [string]$name, [string]$answer, [int]$seconds = 90) {
    $p = Start-Detent $argline $name
    $windows = 0; $text = ''
    $deadline = (Get-Date).AddSeconds($seconds)
    while (-not $p.HasExited -and (Get-Date) -lt $deadline) {
        $w = Find-Dialog 2
        if ($w) {
            $windows++
            Start-Sleep -Milliseconds 600
            $text = Dialog-Text $w
            Add-Content "out\$name.dialog.txt" $text
            if ($windows -eq 1) { Shot-Element $w "$name.png" }
            Press $w $answer
            Start-Sleep -Milliseconds 700
        }
    }
    if (-not $p.HasExited) { $p.Kill() }
    $p.WaitForExit()
    Stop-Ours 'detent-helper'
    $out = (Get-Content "out\$name.out.txt" -Raw -ErrorAction SilentlyContinue)
    @{ code = $p.ExitCode; windows = $windows; dialog = $text; out = "$out" }
}

# Starts the mock depot; returns the process and its pairing link.
function Start-Mock([string]$name) {
    Stop-Ours 'mock-depot'
    $p = Start-Process "$Dir\mock-depot.exe" -ArgumentList '--port', '8740', '--offers', '1' `
        -PassThru -NoNewWindow -RedirectStandardOutput "out\$name.txt" -RedirectStandardError "out\$name.err.txt"
    $deadline = (Get-Date).AddSeconds(30)
    $link = $null
    while (-not $link -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 300
        $link = Get-Content "out\$name.txt" -ErrorAction SilentlyContinue | Where-Object { $_ -like 'detent://pair*' } | Select-Object -First 1
    }
    @{ p = $p; link = $link }
}

function Start-App([string[]]$argv) {
    # Windows PowerShell refuses an empty -ArgumentList.
    $p = if ($argv.Count) { Start-Process -FilePath "$Dir\detent-app.exe" -ArgumentList $argv -PassThru }
         else { Start-Process -FilePath "$Dir\detent-app.exe" -PassThru }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        Start-Sleep -Milliseconds 250
        $p.Refresh()
        if ($p.HasExited -or $p.MainWindowHandle -ne [IntPtr]::Zero) { break }
    }
    $p
}

function App-Shots([string]$label) {
    foreach ($theme in 'light', 'dark') {
        $p = Start-App @('--real', '--state', 'settings', "--theme=$theme", '--size', '960x640')
        if ($p.HasExited) { Check "app Settings ($label, $theme) opens" $false "exit $($p.ExitCode)"; continue }
        Start-Sleep -Seconds 3
        $size = Shot-Window $p.MainWindowHandle "app-settings-$label-$theme.png"
        Check "app Settings ($label, $theme) renders" (-not $p.HasExited) $size
        Stop-Process -Id $p.Id -Force
    }
}

$hkcu = 'HKCU:\Software\Classes'
$hadScheme = Test-Path "$hkcu\detent"
$hadAumid = Test-Path "$hkcu\AppUserModelId\velopack.Detent"
$hadTask = [bool](Get-ScheduledTask -TaskName 'Detent notify*' -ErrorAction SilentlyContinue)

try {
# --- 0. setup ------------------------------------------------------------------
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check 'not elevated' (-not $admin)
foreach ($f in 'detent.exe', 'detent-helper.exe', 'detent-app.exe', 'mock-depot.exe') {
    Check "$f present" (Test-Path "$Dir\$f")
}
if (Test-Path .\SHA256SUMS) {
    $bad = @(Get-Content .\SHA256SUMS | Where-Object { $_ } | ForEach-Object {
        $sum, $file = $_ -split '\s+', 2
        $file = $file.TrimStart('*')
        if ((Sha256 "$Dir\$file") -ne $sum.ToLower()) { $file }
    })
    Check 'binaries match SHA256SUMS' ($bad.Count -eq 0) ($bad -join ', ')
}
if (Get-Process detent -ErrorAction SilentlyContinue) {
    Write-Host 'FAIL detent.exe is running (another Detent test?); run the tests one after the other'
    exit 101
}
Stop-Ours 'detent-helper'
Remove-Item "$env:TEMP\detent-helper-fake" -Recurse -Force -ErrorAction SilentlyContinue
$settings = "$Dir\out\settings.json"
Remove-Item $settings, "$Dir\out\notify.json" -ErrorAction SilentlyContinue
$env:DETENT_SETTINGS = $settings

# --- 1. unpaired app row ------------------------------------------------------------
App-Shots 'unpaired'

# --- 2. pairing, declined in the helper's window ----------------------------------
$real = $Link -ne ''
if ($real) {
    $hostPattern = [regex]::Escape(([Uri][Uri]::UnescapeDataString(($Link -split 'url=', 2)[1].Split('&')[0])).Host)
    $pairLink = $Link
} else {
    $m = Start-Mock 'mock-1'
    Check 'mock depot prints a pairing link' ($null -ne $m.link) "$($m.link)"
    $r = Run-Answering "--fake --test-helper depot pair $($m.link)" 'pair-decline' 'Cancel'
    Check 'decline: one helper window, exit 4' ($r.windows -eq 1 -and $r.code -eq 4) "windows=$($r.windows) exit=$($r.code)"
    $s = if (Test-Path $settings) { Json (Get-Content $settings -Raw) } else { $null }
    Check 'decline: nothing saved' (-not $s -or -not $s.depot)
    Stop-Ours 'mock-depot'
    $m = Start-Mock 'mock-2'
    $hostPattern = '127\.0\.0\.1:8740'
    $pairLink = $m.link
}

# --- 3. pairing, allowed ------------------------------------------------------------
$r = Run-Answering "--fake --test-helper --json depot pair `"$pairLink`"" 'pair-allow' 'Allow'
$doc = Json $r.out
Check 'allow: exit 0, paired' ($r.code -eq 0 -and $doc.data.paired) "exit=$($r.code)"
Check 'helper window asks to allow the server' ($r.dialog -match 'driver server' -and $r.dialog -match $hostPattern -and $r.dialog -match 'command line') $r.dialog
$s = Json (Get-Content $settings -Raw)
Check 'settings: depot saved, catalog/NVIDIA/packs off' ($s.depot.token -and -not $s.sources.catalog -and $s.sources.nvidia -eq 'off' -and -not $s.sources.driver_packs)

$r = Run-Detent '--fake --json depot status' 'status'
$doc = Json $r.out
Check 'status: reachable, notifications on' ($r.code -eq 0 -and $doc.data.reachable -and $doc.data.notify) "exit=$($r.code) version=$($doc.data.version) $($r.err)"

if ($real) {
    # Read-only: Windows Update and the depot are asked, nothing installs.
    $r = Run-Detent '--json updates' 'updates' 900
    $doc = Json $r.out
    $fromDepot = @($doc.data.updates | Where-Object { $_.source -eq 'depot' })
    $depotWarn = @($doc.data.warnings | Where-Object { "$($_.source)$($_.message)" -match 'depot|driver server' })
    Check 'updates: exit 0, no driver server warning' ($r.code -eq 0 -and $depotWarn.Count -eq 0) "exit=$($r.code) updates=$(@($doc.data.updates).Count) from_depot=$($fromDepot.Count) $($depotWarn | ConvertTo-Json -Compress) $($r.err)"
    foreach ($u in $fromDepot) { Write-Host "      depot: $($u.device_name): $($u.installed_version) -> $($u.version) ($($u.title))" }
}

# --- 4. notify: one real toast --------------------------------------------------------
$r = Run-Detent '--json notify' 'notify-1' 300
$doc = Json $r.out
$toasts = Toast-History
if ($doc.data.shown) {
    if ($null -eq $toasts) { Write-Host '      (notification history not readable here)' }
    else {
        $hit = @($toasts | Where-Object { $_ -match [regex]::Escape($doc.data.message) })
        Check 'the toast reached the notification centre' ($hit.Count -ge 1) "$($toasts.Count) Detent notification(s): $($hit | Select-Object -First 1)"
    }
}
if ($real) {
    Check 'notify: checked the real depot' ($r.code -eq 0 -and $doc.data.checked) "exit=$($r.code) msg='$($doc.data.message)' shown=$($doc.data.shown) $($r.err)"
} else {
    Check 'notify: a message, shown as a toast' ($r.code -eq 0 -and $doc.data.message -and $doc.data.shown) "exit=$($r.code) msg='$($doc.data.message)' $($r.err)"
}
Start-Sleep -Milliseconds 1500
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
Shot-Rect $b.X $b.Y $b.Width $b.Height 'toast-screen.png'
Shot-Rect ($b.Right - 480) ($b.Bottom - 320) 480 320 'toast.png'
$r = Run-Detent '--json notify' 'notify-2' 300
$doc = Json $r.out
Check 'notify again: nothing new' ($r.code -eq 0 -and $doc.data.checked -and -not $doc.data.message) "exit=$($r.code) $($r.err)"
Check 'notify state file next to the settings' (Test-Path "$Dir\out\notify.json")

# --- 5. paired app row ----------------------------------------------------------------
App-Shots 'paired'

# --- 6. the scheduled task --------------------------------------------------------------
$r = Run-Detent 'notify --install-task' 'task-install'
$t = Get-ScheduledTask -TaskName 'Detent notify*' -ErrorAction SilentlyContinue | Select-Object -First 1
Check 'install-task: exit 0, task exists' ($r.code -eq 0 -and $t) "exit=$($r.code) $($r.err)"
if ($t) {
    $xml = Export-ScheduledTask -TaskName $t.TaskName
    Set-Content "out\task.xml" $xml
    # Least privilege is the default, which the export leaves out.
    Check 'task runs detent-app.exe --notify, logon + every 4 h, not elevated' (
        $xml -match 'detent-app\.exe' -and $xml -match '<Arguments>--notify</Arguments>' -and
        $xml -match 'LogonTrigger' -and $xml -match 'PT4H' -and $xml -notmatch 'HighestAvailable')
}
$r = Run-Detent 'notify --remove-task' 'task-remove'
$t = Get-ScheduledTask -TaskName 'Detent notify*' -ErrorAction SilentlyContinue
Check 'remove-task: exit 0, task gone' ($r.code -eq 0 -and -not $t) "exit=$($r.code) $($r.err)"

# --- 7. unpair (no window) --------------------------------------------------------------
$r = Run-Answering '--fake --test-helper depot unpair' 'unpair' 'Cancel' 60
$s = Json (Get-Content $settings -Raw)
Check 'unpair: exit 0, no helper window, switches back' ($r.code -eq 0 -and $r.windows -eq 0 -and -not $s.depot -and $s.sources.catalog) "exit=$($r.code) windows=$($r.windows)"
Stop-Ours 'mock-depot'

# --- 8. the detent:// handler (the real app registers it on start) ----------------------
# The real app scans this PC while it is open (read-only); it is closed
# after a few seconds.
$p = Start-App @()
Start-Sleep -Seconds 5
$cmd = (Get-ItemProperty "$hkcu\detent\shell\open\command" -ErrorAction SilentlyContinue).'(default)'
Check 'detent:// opens detent-app.exe --url' ($cmd -and $cmd -like "*detent-app.exe*--url*%1*") "$cmd"
$aumid = (Get-ItemProperty "$hkcu\AppUserModelId\velopack.Detent" -ErrorAction SilentlyContinue).DisplayName
Check 'AppUserModelId registered for the toast' ($aumid -eq 'Detent') "$aumid"
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
finally {
    Stop-Ours 'mock-depot'
    Stop-Ours 'detent-helper'
    Stop-Ours 'detent-app'
    Remove-Item env:DETENT_SETTINGS -ErrorAction SilentlyContinue
    if (-not $hadTask) {
        Get-ScheduledTask -TaskName 'Detent notify*' -ErrorAction SilentlyContinue |
            Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (-not $hadScheme) { Remove-Item "$hkcu\detent" -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not $hadAumid) {
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            try { [Windows.UI.Notifications.ToastNotificationManager]::History.Clear($AppId) } catch {}
        }
        Remove-Item "$hkcu\AppUserModelId\velopack.Detent" -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item "$env:TEMP\detent-helper-fake" -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($failures -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$failures FAILED" }
exit $failures
