# detent.exe -> detent-helper.exe, end to end, in the helper's test mode
# (WORKPLAN section 4). The helper runs with --fake --test-unelevated: no UAC, no
# admin, fake installs and fake rollbacks, its journal in
# %TEMP%\detent-helper-fake. Nothing on this PC changes. The script answers the
# helper's confirmation window through UI Automation, as a person would.
#
#   mkdir C:\detent-test\cli-helper -Force; cd C:\detent-test\cli-helper
#   scp you@build-host:detent/dist/windows/cli/with-helper/* .
#   powershell -ExecutionPolicy Bypass -File .\cli-helper.ps1
#
# Copy results back with:
#   scp .\out\* you@build-host:detent/dist/windows/cli/results-helper/

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8   # keep this file ASCII-only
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

function Stop-TestHelper {
    Get-Process detent-helper -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force
    Start-Sleep -Milliseconds 300
}

# Starts detent.exe in the background with its output in out\<name>.*
function Start-Detent([string]$argline, [string]$name, [string]$exe = "$Dir\detent.exe") {
    $p = Start-Process $exe -ArgumentList $argline -PassThru -NoNewWindow `
        -RedirectStandardOutput "out\$name.out.txt" -RedirectStandardError "out\$name.err.txt"
    # Windows PowerShell 5.1 loses ExitCode unless the handle is opened while
    # the process runs.
    [void]$p.Handle
    $p
}

function Find-Dialog([int]$seconds = 60) {
    $deadline = (Get-Date).AddSeconds($seconds)
    $cond = New-Object System.Windows.Automation.PropertyCondition($UIA::NameProperty, 'Detent')
    while ((Get-Date) -lt $deadline) {
        foreach ($w in $UIA::RootElement.FindAll($Tree::Children, $cond)) {
            if ($w.Current.ClassName -ne '#32770') { continue }
            # Only this folder's helper: never click another session's window.
            $owner = Get-Process -Id $w.Current.ProcessId -ErrorAction SilentlyContinue
            if ($owner -and $owner.Path -and $owner.Path.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase)) { return $w }
        }
        Start-Sleep -Milliseconds 250
    }
    return $null
}

function Dialog-Text($w) {
    ($w.FindAll($Tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
        ForEach-Object { $_.Current.Name }) -join ' | '
}

function Save-Shot($w, [string]$file) {
    $r = $w.Current.BoundingRectangle
    $bmp = New-Object System.Drawing.Bitmap ([int]$r.Width), ([int]$r.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen([int]$r.X, [int]$r.Y, 0, 0, $bmp.Size)
    $bmp.Save("$Dir\out\$file", [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}

# TaskDialog buttons are DirectUI elements: the managed UI Automation client
# may show them only as panes (CCPushButton) without Invoke. Then the script
# presses them as helper.ps1 does, with TDM_CLICK_BUTTON (WM_USER+102) sent
# to the dialog window: 2 = Cancel, 100 = the accept button. This works only
# because the test helper runs at medium integrity, like this script; UIPI
# drops the message for the real, elevated helper's window.
Add-Type -Namespace DetentCli -Name Win -MemberDefinition @'
[DllImport("user32.dll")] public static extern System.IntPtr SendMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);
'@

# Finds the button labelled $name ("Cancel" or the helper's accept label:
# Install / Roll back; assumes an English Windows UI) and invokes it: a
# Button with that name, else any element with that name that supports
# Invoke, else TDM_CLICK_BUTTON when the window shows that label. Returns
# how it clicked, or '' if it couldn't.
function Click($w, [string]$name, [switch]$NoClose) {
    $named = New-Object System.Windows.Automation.PropertyCondition($UIA::NameProperty, $name)
    $button = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($UIA::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)), $named)
    $b = $null; $how = ''
    $e = $w.FindFirst($Tree::Descendants, $button)
    if ($e) { $b = $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern); $how = 'button' }
    else {
        foreach ($e in $w.FindAll($Tree::Descendants, $named)) {
            $pat = $null
            if ($e.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {
                $b = $pat; $how = "$($e.Current.ControlType.ProgrammaticName) $($e.Current.AutomationId)"; break
            }
        }
    }
    if (-not $b -and (Dialog-Text $w) -match [regex]::Escape($name)) {
        $id = if ($name -eq 'Cancel') { 2 } else { 100 }
        [void][DetentCli.Win]::SendMessageW([IntPtr]$w.Current.NativeWindowHandle, 0x466, [IntPtr]$id, [IntPtr]::Zero)
        return 'TDM_CLICK_BUTTON'
    }
    if (-not $b) {
        if ($NoClose) { return '' }
        # Close the window (that is Cancel) so later steps don't find it.
        try { $w.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close() } catch {}
        return ''
    }
    $b.Invoke()
    return $how
}

# Answers every confirmation window with $answer until detent exits.
# Returns @{ code; windows; out } (out = stdout lines).
function Run-Answering([string]$argline, [string]$name, [string]$answer, [int]$seconds = 120) {
    $p = Start-Detent $argline $name
    $windows = 0
    $deadline = (Get-Date).AddSeconds($seconds)
    while (-not $p.HasExited -and (Get-Date) -lt $deadline) {
        $w = Find-Dialog 2
        if ($w) {
            $windows++
            Add-Content "out\$name.dialogs.txt" (Dialog-Text $w)
            if ($windows -eq 1) { Save-Shot $w "$name.png" }
            # The window's buttons may not be invokable the instant it appears:
            # retry for a few seconds before giving up.
            $how = ''
            for ($try = 0; $try -lt 10 -and -not $how; $try++) {
                Start-Sleep -Milliseconds 500
                $how = Click $w $answer -NoClose
            }
            if (-not $how) {
                # Record what the window exposes, then close it.
                foreach ($e in $w.FindAll($Tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition)) {
                    $c = $e.Current
                    $pats = ($e.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName }) -join ','
                    Add-Content "out\$name.dialogs.txt" "ELEMENT $($c.ControlType.ProgrammaticName) id='$($c.AutomationId)' class='$($c.ClassName)' name='$($c.Name)' patterns=$pats"
                }
                $how = Click $w $answer
            }
            Add-Content "out\$name.dialogs.txt" "CLICK $answer -> $(if ($how) { $how } else { 'not found, window closed (= Cancel)' })"
            if (-not $how) { $script:failures++; Write-Host "FAIL  ${name}: could not click $answer" }
            Start-Sleep -Milliseconds 700
        }
    }
    if (-not $p.HasExited) { $p.Kill() }
    $p.WaitForExit()
    # Each check starts a fresh test helper (its journal file survives). A
    # second session on a helper that has just seen a Cancel loses its
    # connection (run 6 on the test PC; reported to the helper/ipc owners),
    # and a timed-out window must not leak into the next check.
    Stop-TestHelper
    $lines = @(Get-Content "out\$name.out.txt" -ErrorAction SilentlyContinue | Where-Object { $_ })
    @{ code = $p.ExitCode; windows = $windows; out = $lines }
}

function Last-Json($lines) {
    try { $lines[-1] | ConvertFrom-Json } catch { $null }
}

try {
# --- clean start --------------------------------------------------------------
Stop-TestHelper
Remove-Item "$env:TEMP\detent-helper-fake" -Recurse -Force -ErrorAction SilentlyContinue
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check 'not elevated' (-not $admin)
Check 'detent-helper.exe is next to detent.exe' (Test-Path "$Dir\detent-helper.exe")

# 1. --test-helper without --fake is a usage error.
$p = Start-Detent 'install --all --test-helper' 'usage'
$p.WaitForExit()
Check '--test-helper without --fake: exit 2' ($p.ExitCode -eq 2) "($($p.ExitCode))"

# 2. Cancel in the helper's window: nothing installed, exit 4 (declined).
$r = Run-Answering 'install --all --fake --test-helper --json' 'install-cancel' 'Cancel'
$j = Last-Json $r.out
Check 'install, Cancel: one confirmation window' ($r.windows -eq 1) "($($r.windows))"
Check 'install, Cancel: exit 4 (declined)' ($r.code -eq 4) "($($r.code)) $($j.kind)"
Check 'install, Cancel: nothing installed' ($j.kind -eq 'install' -and $j.data.summary.installed -eq 0) "($($j.data.summary | ConvertTo-Json -Compress))"

# 3. Install in the helper's window: items install (fake), exit 0 or 3.
$r = Run-Answering 'install --all --fake --test-helper --json' 'install-accept' 'Install'
$j = Last-Json $r.out
Check 'install, Install: at least one window' ($r.windows -ge 1) "($($r.windows))"
Check 'install, Install: exit 0 or 3 (partial failure)' ($r.code -in @(0, 3)) "($($r.code))"
Check 'install, Install: items installed' ($j.kind -eq 'install' -and $j.data.summary.installed -ge 1) "($($j.data.summary | ConvertTo-Json -Compress))"
Check 'install, Install: batch id reported' ($null -ne $j.data.batch) "($($j.data.batch))"
$events = @($r.out | ForEach-Object { try { ($_ | ConvertFrom-Json).data.event } catch {} })
Check 'install, Install: plan and item events' (($events -contains 'plan') -and ($events -contains 'item')) "($(($events | Select-Object -Unique) -join ','))"

# 4. History now comes from the test helper's journal.
$p = Start-Detent 'history --fake --test-helper --json' 'history'
$p.WaitForExit()
$h = Get-Content out\history.out.txt -Raw | ConvertFrom-Json
Check 'history: exit 0, the batch is there' ($p.ExitCode -eq 0 -and $h.data.entries.Count -ge 1) "($($p.ExitCode), $($h.data.entries.Count) entries)"

# 5. Undo, Cancel: exit 4. Then undo, Roll back: exit 0 or 3.
$r = Run-Answering 'undo --fake --test-helper --json' 'undo-cancel' 'Cancel'
Check 'undo, Cancel: exit 4 (declined)' ($r.code -eq 4) "($($r.code), $($r.windows) windows)"
$r = Run-Answering 'undo --fake --test-helper --json' 'undo-accept' 'Roll back'
$j = Last-Json $r.out
Check 'undo, Roll back: one confirmation window' ($r.windows -eq 1) "($($r.windows))"
Check 'undo, Roll back: exit 0 or 3' ($r.code -in @(0, 3)) "($($r.code)) $($j.kind)"

# 6. Without the helper next to it, install fails cleanly: exit 6.
New-Item -ItemType Directory out\alone -Force | Out-Null
Copy-Item "$Dir\detent.exe" out\alone\
$p = Start-Detent 'install --all --fake --test-helper --json' 'alone' "$Dir\out\alone\detent.exe"
$p.WaitForExit()
$e = Last-Json @(Get-Content out\alone.out.txt | Where-Object { $_ })
Check 'install without detent-helper.exe: exit 6' ($p.ExitCode -eq 6 -and $e.data.error -eq 'unavailable') "($($p.ExitCode)) $($e.data.message)"
Remove-Item out\alone -Recurse -Force -ErrorAction SilentlyContinue
} finally {
    Stop-TestHelper
}

Write-Host ''
if ($failures -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$failures FAILED" }
exit $failures
