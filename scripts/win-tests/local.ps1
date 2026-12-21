# Detent without a driver server, on a real Windows PC: what the vendors
# (AMD, Intel, Dell, HP, Lenovo, ASUS) and SDIO offer for this PC's devices,
# how long it takes, and what the caches cost.
#
# Read-only for the system: no installs, no helper, no admin rights, and the
# person's own settings are not touched (DETENT_SETTINGS points at a fresh
# file in .\out, so no driver server is paired and every source is on; the
# vendor and SDIO caches go to .\out\upstreams, and LOCALAPPDATA points at
# .\out\localappdata so the catalog's cache does too). Run in Windows
# PowerShell (5.1) started on its own, not from PowerShell 7:
#
#   mkdir C:\detent-test\local -Force; cd C:\detent-test\local
#   scp you@build-host:detent/dist/windows/local/* .
#   powershell -ExecutionPolicy Bypass -File .\local.ps1 [-Screenshot] [-KeepCache]
#
# -Screenshot also opens detent-app.exe on the same settings, waits for its
# scan and saves out\app.png (the app window only), then closes it.
# Outputs go to .\out\ (device names, ids and driver versions of this PC; no
# personal files). The cache is deleted at the end unless -KeepCache.

param([switch]$Screenshot, [switch]$KeepCache, [int]$AppWaitSeconds = 0)

$ErrorActionPreference = 'Stop'
# Keep this file ASCII-only: Windows PowerShell 5.1 reads BOM-less files as cp1252.
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location $PSScriptRoot
$failures = 0
function Check($name, $ok, $detail = '') {
    if ($ok) { Write-Host "PASS  $name  $detail" }
    else { Write-Host "FAIL  $name  $detail"; $script:failures++ }
}
function DirBytes($p) {
    if (-not (Test-Path $p)) { return 0 }
    $s = (Get-ChildItem $p -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    if ($s) { return [int64]$s } else { return 0 }
}
# Runs detent.exe with $argv; stdout and stderr to files. Returns exit code,
# wall time and peak working set (sampled every 100 ms).
function Timed([string[]]$argv, [string]$outFile, [string]$errFile) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath .\detent.exe -ArgumentList $argv -NoNewWindow -PassThru `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    # Windows PowerShell 5.1 leaves ExitCode empty unless the handle was
    # opened while the process ran.
    $null = $p.Handle
    $peak = 0
    while (-not $p.HasExited) {
        try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 } } catch {}
        Start-Sleep -Milliseconds 100
    }
    $p.WaitForExit()
    $sw.Stop()
    return @{ code = $p.ExitCode; ms = $sw.ElapsedMilliseconds; peak = $peak }
}
# First and last "found" per source from a DETENT_TIMINGS stderr file.
function TimingSummary($errFile) {
    $rows = @{}
    foreach ($l in Get-Content $errFile -ErrorAction SilentlyContinue) {
        if ($l -match '^\+([0-9.]+)s (.+?) (found|failed:|done)(.*)$') {
            $t = [double]$Matches[1]; $src = $Matches[2]; $what = $Matches[3]
            if (-not $rows.ContainsKey($src)) { $rows[$src] = @{ first = $null; last = $null; n = 0; done = $null; failed = @() } }
            $r = $rows[$src]
            switch ($what) {
                'found' { if ($null -eq $r.first) { $r.first = $t }; $r.last = $t; $r.n++ }
                'done' { $r.done = $t }
                default { $r.failed += $Matches[4].Trim() }
            }
        }
    }
    return $rows
}

New-Item -ItemType Directory -Force out | Out-Null
$settings = Join-Path $PSScriptRoot 'out\settings.json'
Remove-Item $settings -ErrorAction SilentlyContinue
Remove-Item out\upstreams, out\localappdata -Recurse -Force -ErrorAction SilentlyContinue
$realLocalAppData = $env:LOCALAPPDATA
$env:LOCALAPPDATA = Join-Path $PSScriptRoot 'out\localappdata'
New-Item -ItemType Directory -Force $env:LOCALAPPDATA | Out-Null
$env:DETENT_SETTINGS = $settings
$env:DETENT_TIMINGS = '1'

# 0. The binaries that were built, not elevated.
foreach ($line in Get-Content .\SHA256SUMS) {
    $want, $file = $line -split '\s+', 2
    $file = $file.TrimStart('*')
    if (Test-Path $file) {
        Check "sha256 $file" ((Get-FileHash $file -Algorithm SHA256).Hash.ToLower() -eq $want.ToLower())
    }
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check 'running as standard user (not elevated)' (-not $isAdmin)

# 1. No driver server, every vendor and SDIO on.
$ErrorActionPreference = 'Continue'
$src = & .\detent.exe sources list --json 2> out\sources-stderr.txt | Out-String
$ErrorActionPreference = 'Stop'
$src | Out-File -Encoding utf8 out\sources.json
$doc = $src | ConvertFrom-Json
$on = @{}; foreach ($s in $doc.data.sources) { $on[$s.name] = $s.on }
Check 'sources: no driver server' (-not $on['depot'])
Check 'sources: vendors and SDIO on' ($on['amd'] -and $on['intel'] -and $on['dell'] -and $on['hp'] -and $on['lenovo'] -and $on['asus'] -and $on['sdio'])

# 2. The devices (for the report).
$ErrorActionPreference = 'Continue'
$scanText = & .\detent.exe scan --json 2> out\scan-stderr.txt | Out-String
$ErrorActionPreference = 'Stop'
$scanText | Out-File -Encoding utf8 out\scan.json
$scan = $scanText | ConvertFrom-Json
$devById = @{}; foreach ($d in $scan.data.devices) { $devById[$d.id] = $d }
Check 'scan: devices' ($scan.data.devices.Count -gt 0) "($($scan.data.devices.Count))"

# 3. `detent --json updates`, cold (empty caches) then warm.
$runs = @{}
foreach ($run in 'cold', 'warm') {
    $r = Timed @('--json', 'updates') "out\updates-$run.json" "out\timings-$run.txt"
    $runs[$run] = $r
    Check "updates ($run): exit 0" ($r.code -eq 0) "($($r.code))"
    Write-Host ("      {0}: {1:N1} s, peak working set {2:N0} MB, cache {3:N1} MB" -f $run, ($r.ms / 1000), ($r.peak / 1MB), ((DirBytes out\upstreams) / 1MB))
}
$cacheBytes = DirBytes out\upstreams
$cacheParts = Get-ChildItem out\upstreams -Directory -ErrorAction SilentlyContinue |
    ForEach-Object { '{0}={1:N1}MB' -f $_.Name, ((DirBytes $_.FullName) / 1MB) }

# 4. Per device: every offer and where it came from; anything suspicious
# (both runs: a source that failed in one may answer in the other).
$report = New-Object Collections.Generic.List[string]
$report.Add("Detent without a driver server on $env:COMPUTERNAME, $(Get-Date -Format s)")
$report.Add(("cold: {0:N1} s, peak {1:N0} MB; warm: {2:N1} s, peak {3:N0} MB; cache {4:N1} MB ({5})" -f `
    ($runs.cold.ms / 1000), ($runs.cold.peak / 1MB), ($runs.warm.ms / 1000), ($runs.warm.peak / 1MB), ($cacheBytes / 1MB), ($cacheParts -join ' ')))
$suspicious = New-Object Collections.Generic.List[string]
foreach ($run in 'cold', 'warm') {
$upd = Get-Content "out\updates-$run.json" -Raw | ConvertFrom-Json
$report.Add('')
$report.Add("=== $run run ===")
$report.Add('Time to first / last candidate per source:')
$t = TimingSummary "out\timings-$run.txt"
foreach ($k in ($t.Keys | Sort-Object)) {
    $r = $t[$k]
    $report.Add(("  {0,-24} {1,3} found  first {2,7}  last {3,7}  done {4,7}  {5}" -f $k, $r.n,
        $(if ($null -ne $r.first) { '{0:N1}s' -f $r.first } else { '-' }),
        $(if ($null -ne $r.last) { '{0:N1}s' -f $r.last } else { '-' }),
        $(if ($null -ne $r.done) { '{0:N1}s' -f $r.done } else { '-' }),
        ($r.failed -join '; ')))
}
$report.Add('')
$report.Add("Offered updates ($($upd.data.updates.Count)):")
foreach ($u in ($upd.data.updates | Sort-Object device_name)) {
    $from = if ($u.upstream) { "$($u.source)/$($u.upstream)" } else { $u.source }
    $report.Add(("  {0}: {1} -> {2} ({3})  from {4}  [{5}] {6}" -f $u.device_name, $u.installed_version, $u.version, $u.date, $from, $u.provider, $u.title))
    $dev = $devById[$u.device_id]
    if ($u.installed_version -and $u.version) {
        try {
            if ([version]$u.version -le [version]$u.installed_version) { $suspicious.Add("$run, lower version: $($u.device_name) $($u.installed_version) -> $($u.version) ($($u.date)) from $from, reason $($u.reason)") }
        } catch {}
    }
    if ($u.tier -eq 'boot_critical_storage') { $suspicious.Add("$run, boot-critical storage: $($u.device_name) -> $($u.version) ($($u.date)) from $from, in install-all: $($u.in_install_all)") }
    if ($dev -and $dev.driver -and $dev.driver.date -and $u.date -and ($u.date -lt $dev.driver.date)) {
        $suspicious.Add("$run, older date: $($u.device_name) $($dev.driver.date) -> $($u.date) from $from")
    }
}
$report.Add('')
$report.Add("Not offered ($($upd.data.not_offered.Count)), by reason:")
$upd.data.not_offered | Group-Object reason | ForEach-Object { $report.Add(("  {0,-20} {1}" -f $_.Name, $_.Count)) }
$report.Add('')
$report.Add("Warnings: $(($upd.data.warnings | ForEach-Object { "$($_.source): $($_.message)" }) -join ' | ')")
}
$report.Add('')
$report.Add("Suspicious ($($suspicious.Count)):")
foreach ($s in $suspicious) { $report.Add("  $s") }
$report | Out-File -Encoding utf8 out\local-report.txt
$report | ForEach-Object { Write-Host $_ }
Check 'no suspicious offers' ($suspicious.Count -eq 0) "($($suspicious.Count))"

# 5. The app on the same settings: one screenshot of its window.
if ($Screenshot) {
    Add-Type -AssemblyName System.Drawing
    Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
}
'@
    $wait = if ($AppWaitSeconds -gt 0) { $AppWaitSeconds } else { [math]::Ceiling($runs.warm.ms / 1000) + 15 }
    $app = Start-Process -FilePath .\detent-app.exe -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while ($app.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300; $app.Refresh() }
    Start-Sleep -Seconds $wait
    $app.Refresh()
    $h = $app.MainWindowHandle
    if ($h -ne 0) {
        [Win]::SetForegroundWindow($h) | Out-Null
        Start-Sleep -Milliseconds 500
        $rc = New-Object Win+RECT
        [Win]::GetWindowRect($h, [ref]$rc) | Out-Null
        $bmp = New-Object Drawing.Bitmap ($rc.R - $rc.L), ($rc.B - $rc.T)
        $g = [Drawing.Graphics]::FromImage($bmp)
        $hdc = $g.GetHdc()
        # PW_RENDERFULLCONTENT (2): GPU-drawn windows too.
        $ok = [Win]::PrintWindow($h, $hdc, 2)
        $g.ReleaseHdc($hdc)
        if (-not $ok) { $g.CopyFromScreen($rc.L, $rc.T, 0, 0, $bmp.Size) }
        $bmp.Save((Join-Path $PSScriptRoot 'out\app.png'), [Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        Check 'app screenshot saved' (Test-Path out\app.png)
    } else {
        Check 'app window found' $false
    }
    Stop-Process -Id $app.Id -ErrorAction SilentlyContinue
}

if (-not $KeepCache) { Remove-Item out\upstreams, out\localappdata -Recurse -Force -ErrorAction SilentlyContinue }
Remove-Item Env:\DETENT_SETTINGS, Env:\DETENT_TIMINGS -ErrorAction SilentlyContinue
$env:LOCALAPPDATA = $realLocalAppData
Write-Host ''
if ($failures -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$failures FAILED" }
