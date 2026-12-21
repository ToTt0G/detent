# Detent helper checks on Windows. Needs NO admin rights and installs nothing:
# it runs detent-helper.exe in `--fake --test-unelevated` mode (a fake PC in
# memory, a separate pipe, a journal under %TEMP%\detent-helper-fake) and
# drives it with pipe_probe.exe, clicking the helper's own confirmation
# window through UI Automation.
#
# Setup (from a NON-elevated PowerShell, in an interactive desktop session):
#   mkdir C:\detent-test\helper -Force
#   scp you@build-host:detent/dist/windows/helper/* C:\detent-test\helper\
#   powershell -ExecutionPolicy Bypass -File C:\detent-test\helper\helper.ps1
#
# Prints PASS/FAIL per check; the exit code is the number of failures.
# Screenshots of the confirmation window are saved next to the binaries.

param([string]$Dir = $PSScriptRoot)
if (-not $Dir) { $Dir = 'C:\detent-test\helper' }
$ErrorActionPreference = 'Stop'
Set-Location $Dir

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'FAIL run this from a NON-elevated PowerShell (the checks must not run as admin)'
    exit 100
}
# Other Detent tests (cli-helper.ps1) start and stop helpers on the same test
# pipe; running both at once makes both meaningless.
if (Get-Process detent -ErrorAction SilentlyContinue) {
    Write-Host 'FAIL detent.exe is running (another Detent test?); run the tests one after the other'
    exit 101
}

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
$UIA = [System.Windows.Automation.AutomationElement]
$Tree = [System.Windows.Automation.TreeScope]
$script:failures = 0

function Result([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "PASS $name" } else { $script:failures++; Write-Host "FAIL $name $detail" }
}

function Stop-TestHelper {
    Get-Process detent-helper -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force
    Start-Sleep -Milliseconds 300
}

function Start-Helper([string[]]$HelperArgs, [switch]$Wait) {
    $env:__COMPAT_LAYER = 'RunAsInvoker'   # ignore requireAdministrator: test mode only
    # Windows PowerShell 5.1 rejects an empty -ArgumentList.
    # Started hidden, the worst case: Windows passes that on to a process's
    # first window, and 0.2.0's confirmation was never seen because of it.
    $sp = @{ FilePath = "$Dir\detent-helper.exe"; PassThru = $true; Wait = [bool]$Wait; WindowStyle = 'Hidden' }
    if ($HelperArgs.Count -gt 0) { $sp.ArgumentList = $HelperArgs }
    try { Start-Process @sp } finally { Remove-Item env:__COMPAT_LAYER -ErrorAction SilentlyContinue }
}

function Start-Probe([string]$cmd, [string]$out) {
    Remove-Item $out -ErrorAction SilentlyContinue
    Start-Process "$Dir\pipe_probe.exe" -ArgumentList $cmd -PassThru -NoNewWindow -RedirectStandardOutput $out
}

function Find-Dialog([int]$seconds = 60) {
    $deadline = (Get-Date).AddSeconds($seconds)
    $cond = New-Object System.Windows.Automation.PropertyCondition($UIA::NameProperty, 'Detent')
    do {
        foreach ($w in $UIA::RootElement.FindAll($Tree::Children, $cond)) {
            if ($w.Current.ClassName -eq '#32770') { return $w }
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    return $null
}

function Dialog-Text($w) {
    ($w.FindAll($Tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
        ForEach-Object { $_.Current.Name }) -join "`n"
}

function Save-Shot($w, [string]$file) {
    $r = $w.Current.BoundingRectangle
    $bmp = New-Object System.Drawing.Bitmap ([int]$r.Width), ([int]$r.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen([int]$r.X, [int]$r.Y, 0, 0, $bmp.Size)
    $bmp.Save("$Dir\$file", [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}

# TaskDialog buttons are DirectUI elements: UI Automation shows them only as
# panes, without Invoke. The script presses them the way the dialog's own
# API does, with TDM_CLICK_BUTTON (WM_USER+102) sent to the dialog window:
# 2 = Cancel, 100 = the helper's accept button (Install / Add / Roll back).
# This works only because the test helper runs at medium integrity, like
# this script. UIPI drops exactly this message when it is sent to the real,
# elevated helper's window: the protection the confirmation relies on.
Add-Type -Namespace Detent -Name Win -MemberDefinition @'
[DllImport("user32.dll")] public static extern System.IntPtr SendMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr h);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern System.IntPtr FindWindowW(string c, string t);
'@

function Focused-Name {
    try { $UIA::FocusedElement.Current.Name } catch { '' }
}

# The name of the focused element once the dialog is in front.
function Dialog-Focus($w) {
    [void][Detent.Win]::SetForegroundWindow([IntPtr]$w.Current.NativeWindowHandle)
    Start-Sleep -Milliseconds 300
    Focused-Name
}

function Click($w, [string]$name) {
    $id = if ($name -eq 'Cancel') { 2 } else { 100 }
    $text = Dialog-Text $w
    if ($name -ne 'Cancel' -and $text -notmatch [regex]::Escape($name)) {
        Write-Host "  (no '$name' button in the window)"
        [void][Detent.Win]::SendMessageW([IntPtr]$w.Current.NativeWindowHandle, 0x466, [IntPtr]2, [IntPtr]::Zero)
        return $false
    }
    [void][Detent.Win]::SendMessageW([IntPtr]$w.Current.NativeWindowHandle, 0x466, [IntPtr]$id, [IntPtr]::Zero)
    return $true
}

function Wait-DialogGone([int]$seconds = 15) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline -and (Find-Dialog 0)) { Start-Sleep -Milliseconds 250 }
}

function Wait-Probe($p, [int]$seconds) {
    if (-not $p.WaitForExit($seconds * 1000)) { $p.Kill(); return $false }
    return $true
}

# --- clean start ------------------------------------------------------------
Stop-TestHelper
Remove-Item "$env:TEMP\detent-helper-fake" -Recurse -Force -ErrorAction SilentlyContinue

# --- refusals ---------------------------------------------------------------
$p = Start-Helper @() -Wait
Result 'real mode refuses to run unelevated (exit 3)' ($p.ExitCode -eq 3) "exit $($p.ExitCode)"
$p = Start-Helper @('--test-unelevated') -Wait
Result '--test-unelevated without --fake is refused (exit 2)' ($p.ExitCode -eq 2) "exit $($p.ExitCode)"

# --- start, status ----------------------------------------------------------
$o = & "$Dir\pipe_probe.exe" status
Result 'status before start says not running' ("$o" -match 'not running') "$o"
$o = & "$Dir\pipe_probe.exe" ensure
Result 'probe starts the test helper' ("$o" -match '^OK running') "$o"
$o = & "$Dir\pipe_probe.exe" status
Result 'status is Idle' ("$o" -match '^OK Idle') "$o"

# A short idle timeout, so a helper that is wrongly allowed to start ends soon.
$p = Start-Helper @('--fake', '--test-unelevated', '--idle-timeout', '5') -Wait
Result 'a second helper for the same session is refused (exit 5)' ($p.ExitCode -eq 5) "exit $($p.ExitCode)"

# --- framing / handshake ----------------------------------------------------
$o = & "$Dir\pipe_probe.exe" bad-frames
Result 'malformed frames get an error and a closed connection' ($LASTEXITCODE -eq 0) ($o -join ' | ')

# --- client outside the helper's directory ----------------------------------
$else = Join-Path $env:TEMP 'detent-probe-elsewhere'
New-Item -ItemType Directory $else -Force | Out-Null
Copy-Item "$Dir\pipe_probe.exe" $else -Force
$o = & "$else\pipe_probe.exe" status
$refused = Select-String -Path "$env:TEMP\detent-helper-fake\helper.log" -Pattern 'refused a client' -Quiet
Result 'a client from another directory is disconnected' ("$o" -match '^ERROR' -and "$o" -notmatch 'not running' -and $refused) "$o"
Remove-Item $else -Recurse -Force -ErrorAction SilentlyContinue   # may be held briefly (e.g. by antivirus)

# --- a helper started hidden ------------------------------------------------
# As 0.2.0 started the elevated one. `pipe_probe ensure` uses a default
# STARTUPINFO, so its helper would show the window whatever the code does.
Stop-TestHelper
[void](Start-Helper @('--fake', '--test-unelevated'))
$deadline = (Get-Date).AddSeconds(15)
do {
    $o = & "$Dir\pipe_probe.exe" status
    if ("$o" -match '^OK Idle') { break }
    Start-Sleep -Milliseconds 200
} while ((Get-Date) -lt $deadline)
Result 'a helper started hidden serves the pipe' ("$o" -match '^OK Idle') "$o"

# --- decline ----------------------------------------------------------------
$probe = Start-Probe 'install' "$Dir\probe-decline.txt"
# Plain Win32 first: UI Automation or SetForegroundWindow might reveal it.
$h = [IntPtr]::Zero
$deadline = (Get-Date).AddSeconds(60)
while ($h -eq [IntPtr]::Zero -and (Get-Date) -lt $deadline) {
    $h = [Detent.Win]::FindWindowW('#32770', 'Detent')
    Start-Sleep -Milliseconds 20
}
$visible = $false
$deadline = (Get-Date).AddSeconds(5)
while ($h -ne [IntPtr]::Zero -and -not $visible -and (Get-Date) -lt $deadline) {
    $visible = [Detent.Win]::IsWindowVisible($h)
    Start-Sleep -Milliseconds 50
}
Result 'confirmation window appears' ($h -ne [IntPtr]::Zero)
Result 'confirmation window is visible though the helper was started hidden' $visible "hwnd $h"
if ($h -ne [IntPtr]::Zero -and -not $visible) {
    # Cancel the unseen window so the run goes on.
    [void][Detent.Win]::SendMessageW($h, 0x466, [IntPtr]2, [IntPtr]::Zero)
}
$w = if ($visible) { Find-Dialog 5 } else { $null }
if ($w) {
    $text = Dialog-Text $w
    Result 'window lists the drivers and who asked' ($text -match 'Install \d+ drivers\?' -and $text -match 'command line') $text
    Save-Shot $w 'dialog-install.png'
    $f = Dialog-Focus $w
    Result 'Cancel is the default (has keyboard focus)' ($f -eq 'Cancel') "focused: '$f'"
    Result 'Cancel pressed' (Click $w 'Cancel')
}
$done = Wait-Probe $probe 60
$out = Get-Content "$Dir\probe-decline.txt" -Raw
Wait-DialogGone
Result 'declined: nothing installed, user told why' ($done -and $out -match 'chose Cancel' -and $out -match 'FINISHED done=0') $out

# --- accept, full fake batch ------------------------------------------------
$probe = Start-Probe 'install' "$Dir\probe-install.txt"
$w = Find-Dialog 60
if ($w) { Result 'Install pressed' (Click $w 'Install') } else { Result 'confirmation window appears (2nd)' $false }
$done = Wait-Probe $probe 240
$out = Get-Content "$Dir\probe-install.txt" -Raw
Wait-DialogGone
Result 'batch runs to the end through the pipe' ($done -and $out -match 'FINISHED done=(\d+) failed=0') $out
Result 'restore point reported' ($out -match 'EVENT restore-point') ''
$journal = "$env:TEMP\detent-helper-fake\journal.json"
$j = if (Test-Path $journal) { Get-Content $journal -Raw | ConvertFrom-Json } else { $null }
$installed = if ($j) { @($j.entries[0].items | Where-Object { $_.outcome.outcome -eq 'installed' }).Count } else { 0 }
Result 'journal records before/after for each install' ($installed -gt 0 -and $j.entries[0].finished_at) "installed=$installed"

# --- rollback ---------------------------------------------------------------
$probe = Start-Probe 'rollback' "$Dir\probe-rollback.txt"
$w = Find-Dialog 60
if ($w) {
    $text = Dialog-Text $w
    Result 'rollback window names the device' ($text -match 'Roll back the driver for') $text
    Save-Shot $w 'dialog-rollback.png'
    Result 'Roll back pressed' (Click $w 'Roll back')
} else { Result 'rollback window appears' $false }
$done = Wait-Probe $probe 60
$out = Get-Content "$Dir\probe-rollback.txt" -Raw
Result 'rollback done and journaled' ($done -and $out -match 'OK rollback') $out

# --- idle exit --------------------------------------------------------------
Stop-TestHelper
$h = Start-Helper @('--fake', '--test-unelevated', '--idle-timeout', '3')
$gone = $h.WaitForExit(15000)
Result 'helper exits when idle' ($gone -and $h.ExitCode -eq 0) "exit $($h.ExitCode)"

Stop-TestHelper
Write-Host '--- helper.log (last 30 lines) ---'
Get-Content "$env:TEMP\detent-helper-fake\helper.log" -Tail 30 -ErrorAction SilentlyContinue
Write-Host "DONE failures=$script:failures"
exit $script:failures
