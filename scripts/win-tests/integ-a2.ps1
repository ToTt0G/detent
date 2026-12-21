# Backend integration checks, round 2 (read-only) on the Windows PC.
#
# Installs NOTHING and needs NO admin rights. Everything goes to the FAKE,
# unelevated helper (--fake --test-unelevated: a made-up PC, fake installer,
# fake restore points, journal in %TEMP%\detent-helper-fake).
#   1. first-real-install.ps1 parses (PowerShell parser only; not run)
#   2. a fake batch install accepted through the confirmation window
#      (UI Automation Invoke on "Install"), while pipe_probe identity reads
#      who serves the pipe (expect elevated=False for the test helper)
#   3. undo of that whole batch in ONE confirmation (RollbackEntry,
#      protocol 3), accepted through "Roll back"
#   4. integ-a.ps1 again (signature checks, tamper test, facts, readback)
#
# Setup (NON-elevated PowerShell, interactive desktop):
#   mkdir C:\detent-test\integ-a -Force
#   scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/integ-a/* C:\detent-test\integ-a\
#   powershell -ExecutionPolicy Bypass -File C:\detent-test\integ-a\integ-a2.ps1
# Results: C:\detent-test\integ-a\out\ (copy back with scp).

param([string]$Dir = $PSScriptRoot)
$ErrorActionPreference = 'Continue'
Set-Location $Dir
New-Item -ItemType Directory -Force out | Out-Null
$script:failures = 0
function Result([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "PASS $name $detail" -ForegroundColor Green }
    else { Write-Host "FAIL $name $detail" -ForegroundColor Red; $script:failures++ }
    "$(if ($ok) {'PASS'} else {'FAIL'}) $name $detail" | Out-File -Append -Encoding utf8 out\integ-a2-results.txt
}
Remove-Item out\integ-a2-results.txt -ErrorAction SilentlyContinue

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this from a normal PowerShell, not as administrator.' -ForegroundColor Red
    exit 99
}
if (Get-Process detent, detent-app, detent-helper -ErrorAction SilentlyContinue) {
    Write-Host 'Another Detent program is running (detent, detent-app or detent-helper); close it first. Tests must run one at a time.' -ForegroundColor Red
    exit 98
}

# The process id of the test helper pipe_probe started from this folder
# (0 if none appears within $seconds). uia_dump only looks at that
# process's window, never at another Detent window that happens to be open.
function Get-HelperPid([int]$seconds = 30) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $p = Get-Process detent-helper -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Dir*" } | Select-Object -First 1
        if ($p) { return $p.Id }
        Start-Sleep -Milliseconds 250
    }
    return 0
}

# 1. The first-install script parses.
$tokens = $null; $errs = $null
[void][System.Management.Automation.Language.Parser]::ParseFile("$Dir\first-real-install.ps1", [ref]$tokens, [ref]$errs)
Result 'first-real-install.ps1 parses' ($errs.Count -eq 0) (($errs | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')

# Accepts every Detent window named $button until $probe exits.
function Accept-All($probe, [string]$button, [string]$tag) {
    $n = 0; $dumps = @()
    $hp = Get-HelperPid
    Result "${tag}: test helper started" ($hp -ne 0) "pid=$hp"
    if ($hp -eq 0) { $probe.Kill(); return ,$dumps }
    while (-not $probe.HasExited -and $n -lt 6) {
        $d = @(.\uia_dump.exe --wait 20 --pid $hp)
        if ($d.Count -eq 0 -or "$($d[0])" -notmatch '^WINDOW') { break }
        $dumps += $d
        if ($n -eq 0 -and $tag -eq 'install') {
            $id = .\pipe_probe.exe identity
            $id | Out-File -Encoding utf8 out\identity.txt
            Result 'identity: read the test helper''s owner and integrity' ("$id" -match '^OK identity') "$id"
            Result 'identity: test helper is NOT elevated' ("$id" -match 'elevated=false') ''
        }
        $inv = .\uia_dump.exe --wait 5 --pid $hp --invoke $button | Select-Object -Last 1
        Result "${tag}: pressed $button through InvokePattern" ($LASTEXITCODE -eq 0 -and "$inv" -cmatch '^INVOKED ') "$inv"
        $n++
        Start-Sleep -Seconds 2
    }
    $dumps | Out-File -Encoding utf8 "out\uia-$tag.txt"
    if (-not $probe.WaitForExit(120000)) { $probe.Kill() }
    return ,$dumps
}

# 2. Fake install, accepted.
Remove-Item "$env:TEMP\detent-helper-fake" -Recurse -Force -ErrorAction SilentlyContinue
$probe = Start-Process "$Dir\pipe_probe.exe" -ArgumentList 'install' -PassThru -NoNewWindow -RedirectStandardOutput "$Dir\out\probe-install.txt"
$d = Accept-All $probe 'Install' 'install'
$out = Get-Content "$Dir\out\probe-install.txt" -Raw
Write-Host $out
$m = [regex]::Match("$out", 'FINISHED done=[1-9]\d*')
Result 'install: batch finished' $m.Success $m.Value
$journal = "$env:TEMP\detent-helper-fake\journal.json"
Result 'install: fake journal written' (Test-Path $journal)

# 3. Undo the whole batch, one confirmation.
Start-Sleep -Seconds 3
$probe = Start-Process "$Dir\pipe_probe.exe" -ArgumentList 'undo-entry' -PassThru -NoNewWindow -RedirectStandardOutput "$Dir\out\probe-undo-entry.txt"
$d = Accept-All $probe 'Roll back' 'undo'
$out = Get-Content "$Dir\out\probe-undo-entry.txt" -Raw
Write-Host $out
$windows = @($d | Where-Object { $_ -match '^WINDOW' })
Result 'undo: exactly one confirmation window' ($windows.Count -eq 1) "$($windows.Count)"
$m = [regex]::Match("$out", 'OK undo-entry #?\d+: [1-9]\d* device')
Result 'undo: all devices rolled back in one request' $m.Success $m.Value
# The fake PC's fingerprint reader had no driver before (a pack driver was
# its first), so it is reported as not undoable, with the way to remove it.
$failedLines = @("$out" -split "`n" | Where-Object { $_ -match 'Failed' })
$unexpected = @($failedLines | Where-Object { $_ -notmatch 'had no driver before' })
Result 'undo: no device failed (one that had no driver is explained instead)' ($m.Success -and $unexpected.Count -eq 0) "$($unexpected -join ' | ')"
Get-Process detent-helper -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Dir*" } | Stop-Process -Force
Copy-Item "$env:TEMP\detent-helper-fake\helper.log" out\fake-helper.log -ErrorAction SilentlyContinue

Write-Host "integ-a2 failures=$script:failures"

# 4. Round 1 again (wait for the helper to go away first).
Start-Sleep -Seconds 5
& powershell -ExecutionPolicy Bypass -File "$Dir\integ-a.ps1"
$a = $LASTEXITCODE
Write-Host "DONE integ-a2 failures=$script:failures integ-a failures=$a"
exit ($script:failures + $a)
