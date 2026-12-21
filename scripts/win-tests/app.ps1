# Visual and idle checks for detent-app.exe on a real Windows PC (WORKPLAN
# section 3). Fake data only: installs nothing, changes no settings, needs no
# admin rights. Run in a normal PowerShell, signed in at the desktop (the
# screenshots need a visible window):
#
#   mkdir C:\detent-test\app -Force; cd C:\detent-test\app
#   scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/app/* .
#   powershell -ExecutionPolicy Bypass -File .\app.ps1
#
# Screenshots of each --state (light and dark) go to .\out\. Copy them back:
#   scp .\out\* t3dev@basement-server:/srv/t3/repos/detent/dist/windows/app/results/

$ErrorActionPreference = 'Stop'
# Keep this file ASCII-only: Windows PowerShell 5.1 reads BOM-less files as cp1252.
Set-Location $PSScriptRoot
$failures = 0
function Check($name, $ok, $detail = '') {
    if ($ok) { Write-Host "PASS  $name  $detail" }
    else { Write-Host "FAIL  $name  $detail"; $script:failures++ }
}

Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class W {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
}
'@
# Physical pixels for GetWindowRect and CopyFromScreen (the app is DPI aware).
[W]::SetProcessDPIAware() | Out-Null

New-Item -ItemType Directory -Force out | Out-Null

# 0. The binary is the one that was built, and we're not elevated.
$want = ((Get-Content .\SHA256SUMS) -split '\s+')[0].ToLower()
$have = (Get-FileHash .\detent-app.exe -Algorithm SHA256).Hash.ToLower()
Check 'sha256 matches SHA256SUMS' ($want -eq $have)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check 'running as standard user (not elevated)' (-not $isAdmin)

# Starts the app, waits for its window, returns the process.
function Start-App([string[]]$argv) {
    $p = Start-Process -FilePath .\detent-app.exe -ArgumentList $argv -PassThru
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        Start-Sleep -Milliseconds 250
        $p.Refresh()
        if ($p.HasExited) { return $p }
        if ($p.MainWindowHandle -ne [IntPtr]::Zero) { return $p }
    }
    return $p
}
function Shot($p, [string]$file) {
    [W]::SetForegroundWindow($p.MainWindowHandle) | Out-Null
    Start-Sleep -Milliseconds 400
    $r = New-Object W+RECT
    [W]::GetWindowRect($p.MainWindowHandle, [ref]$r) | Out-Null
    $w = $r.R - $r.L; $h = $r.B - $r.T
    $bmp = New-Object Drawing.Bitmap $w, $h
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
    $bmp.Save((Join-Path $PWD $file), [Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    return "${w}x${h}"
}

# 1. Every prototype state, light and dark, at 960x640 logical px.
$states = 'idle','scanning','results','detail','installing','queue','done','restart','error','uptodate','settings','history','appupdate','list','group','skip'
foreach ($theme in 'light','dark') {
    foreach ($s in $states) {
        $p = Start-App @('--fake', '--state', $s, "--theme=$theme", '--size', '960x640')
        if ($p.HasExited) { Check "state $s ($theme): window opens" $false "exited with $($p.ExitCode)"; continue }
        # Scanning is a live scan: catch it part-way.
        if ($s -eq 'scanning') { Start-Sleep -Milliseconds 800 } else { Start-Sleep -Seconds 3 }
        $size = Shot $p "out\$theme-$s.png"
        Check "state $s ($theme): window opens and renders" (-not $p.HasExited) $size
        Stop-Process -Id $p.Id -Force
    }
}

# 2. 300 drivers: grouping and the dial stay responsive.
$p = Start-App @('--fake=300', '--size', '960x640')
Start-Sleep -Seconds 12
$size = Shot $p 'out\light-300-results.png'
$p.Refresh()
Check '300 drivers: still responding after the scan' ($p.Responding -and -not $p.HasExited) $size
Stop-Process -Id $p.Id -Force

# 3. Idle CPU: after the state settles the app draws no frames. GPUI's Windows
# backend still wakes the UI thread on every vsync (RedrawWindow on each window;
# the frame callback then finds nothing dirty), which measured 1.1-2.5% of one
# core on the test PC with nothing animating. A redraw loop costs far more, so
# only above 5% does this fail.
$p = Start-App @('--fake', '--state', 'results', '--size', '960x640')
Start-Sleep -Seconds 8
$p.Refresh(); $t0 = $p.TotalProcessorTime
Start-Sleep -Seconds 10
$p.Refresh(); $t1 = $p.TotalProcessorTime
$pct = ($t1 - $t0).TotalMilliseconds / 10000.0 * 100.0
Write-Host ('INFO  idle CPU {0:N2}% of one core over 10 s' -f $pct)
Check 'idle CPU under 5% of one core (no redraw loop)' ($pct -lt 5.0) ('{0:N2}%' -f $pct)
$mb = [math]::Round($p.WorkingSet64 / 1MB)
Write-Host "INFO  working set ${mb} MB"
Stop-Process -Id $p.Id -Force

# 4. Minimised and restored: still renders (the d3d11 swap chain survives).
$p = Start-App @('--fake', '--state', 'results', '--size', '960x640')
Start-Sleep -Seconds 3
$sh = New-Object -ComObject Shell.Application
$sh.MinimizeAll(); Start-Sleep -Seconds 2; $sh.UndoMinimizeALL(); Start-Sleep -Seconds 2
$size = Shot $p 'out\light-after-restore.png'
$p.Refresh()
Check 'renders after minimise and restore' (-not $p.HasExited) $size
Stop-Process -Id $p.Id -Force

Write-Host ''
if ($failures -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$failures FAILED"; exit 1 }
