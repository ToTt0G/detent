# The helper's confirmation window must be visible even when the helper was
# started hidden (0.2.0's was not: Windows hands a starter's SW_HIDE to a
# process's first ShowWindow, and the unseen window waited forever).
#
# Unlike helper.ps1 this runs elevated or not, so CI runs it on GitHub's
# (elevated) Windows runners. Elevated, `--fake --test-unelevated` still
# installs nothing; it only keeps its fake files under %ProgramData%.
#
#   powershell -ExecutionPolicy Bypass -File hidden-window.ps1 -Helper <detent-helper.exe> -Probe <pipe_probe.exe>
#
# Prints PASS/FAIL lines; the exit code is the number of failures.

param(
    [Parameter(Mandatory = $true)][string]$Helper,
    [Parameter(Mandatory = $true)][string]$Probe
)
$ErrorActionPreference = 'Stop'

# The helper admits clients from its own folder only.
$dir = Join-Path ([IO.Path]::GetTempPath()) "detent-hidden-window-$PID"
New-Item -ItemType Directory $dir -Force | Out-Null
Copy-Item $Helper "$dir\detent-helper.exe"
Copy-Item $Probe "$dir\pipe_probe.exe"

Add-Type -Namespace Detent -Name Win -MemberDefinition @'
[DllImport("user32.dll")] public static extern System.IntPtr SendMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr h);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern System.IntPtr FindWindowW(string c, string t);
'@

$script:failures = 0
function Result([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "PASS $name" } else { $script:failures++; Write-Host "FAIL $name $detail" }
}

$helperProc = $null
$probeProc = $null
try {
    # Start-Process without redirection goes through ShellExecuteEx, and
    # -WindowStyle Hidden makes that nShow = SW_HIDE: the helper gets
    # STARTF_USESHOWWINDOW + SW_HIDE, as 0.2.0's was started. RunAsInvoker
    # skips the requireAdministrator prompt when this runs unelevated.
    $env:__COMPAT_LAYER = 'RunAsInvoker'
    try {
        $helperProc = Start-Process "$dir\detent-helper.exe" -ArgumentList '--fake', '--test-unelevated' -WindowStyle Hidden -PassThru
    } finally { Remove-Item env:__COMPAT_LAYER -ErrorAction SilentlyContinue }

    $deadline = (Get-Date).AddSeconds(30)
    do {
        $o = & "$dir\pipe_probe.exe" status
        if ("$o" -match '^OK Idle') { break }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $deadline -and -not $helperProc.HasExited)
    Result 'a helper started hidden serves the pipe' ("$o" -match '^OK Idle') "$o (helper exited: $($helperProc.HasExited))"

    # `install` asks for confirmation; the window is looked up by plain Win32
    # only, since UI Automation or SetForegroundWindow could reveal it.
    $probeProc = Start-Process "$dir\pipe_probe.exe" -ArgumentList 'install' -PassThru -NoNewWindow -RedirectStandardOutput "$dir\probe.txt"
    $h = [IntPtr]::Zero
    $deadline = (Get-Date).AddSeconds(60)
    while ($h -eq [IntPtr]::Zero -and (Get-Date) -lt $deadline -and -not $probeProc.HasExited) {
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

    if ($h -ne [IntPtr]::Zero) {
        # TDM_CLICK_BUTTON (WM_USER+102), IDCANCEL: decline, so nothing runs.
        [void][Detent.Win]::SendMessageW($h, 0x466, [IntPtr]2, [IntPtr]::Zero)
    }
    $done = $probeProc.WaitForExit(60000)
    $out = Get-Content "$dir\probe.txt" -Raw -ErrorAction SilentlyContinue
    Result 'declined batch ends without installing' ($done -and $out -match 'FINISHED done=0') "$out"
} finally {
    if ($probeProc -and -not $probeProc.HasExited) { $probeProc.Kill() }
    if ($helperProc -and -not $helperProc.HasExited) { $helperProc.Kill(); [void]$helperProc.WaitForExit(10000) }
    if ($script:failures -gt 0) {
        # The fake helper logs under %TEMP% unelevated, %ProgramData% elevated.
        Get-ChildItem "$env:TEMP\detent-helper-fake\helper.log", "$env:ProgramData\Detent\fake\helper.log", "$env:ProgramData\Detent\helper.log" -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host "--- $($_.FullName) (last 30 lines) ---"; Get-Content $_.FullName -Tail 30 }
    }
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "DONE failures=$script:failures"
exit $script:failures
