# Detent's first real driver install: ONE Windows Update driver, the
# SteelSeries extension driver, through the elevated helper. Then check the
# journal, then undo it. See docs/FIRST_INSTALL_TEST.md for the full steps.
#
#   powershell -ExecutionPolicy Bypass -File .\first-real-install.ps1          # restore point + install
#   powershell -ExecutionPolicy Bypass -File .\first-real-install.ps1 -Undo    # undo it
#
# Run it from a NORMAL (not "Run as administrator") PowerShell. Windows asks
# for administrator permission twice during the install (once for the
# restore point, once for Detent's helper) and Detent's own window asks you
# to confirm the driver. Nothing changes unless you click Yes / Install.
#
# Everything it sees is saved in .\out\ next to this script.

param(
    [switch]$Undo,
    [string]$Dir = $PSScriptRoot
)
# 'Continue': Windows PowerShell 5.1 turns a native program's stderr into a
# terminating error under 'Stop'. Every failure below is checked explicitly.
$ErrorActionPreference = 'Continue'
if (-not $Dir) { $Dir = (Get-Location).Path }
Set-Location $Dir
New-Item -ItemType Directory -Force out | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path "out\transcript-$stamp.txt" | Out-Null

function Step([string]$text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }
function Stop-Test([string]$why) {
    Write-Host ''
    Write-Host "STOPPED: $why" -ForegroundColor Red
    Write-Host 'Nothing more was changed. The files in .\out\ show what was seen.'
    Stop-Transcript | Out-Null
    exit 1
}
function Detent-Json([string[]]$cmd, [string]$file) {
    $text = & .\detent.exe --json @cmd 2> "out\$file.stderr.txt" | Out-String
    $code = $LASTEXITCODE
    $text | Out-File -Encoding utf8 "out\$file"
    try { $doc = $text | ConvertFrom-Json } catch { $doc = $null }
    return @{ code = $code; doc = $doc; text = $text }
}
function Extension-Packages([string]$file) {
    $t = (pnputil /enum-drivers /class Extension 2>&1) | Out-String
    $t | Out-File -Encoding utf8 "out\$file"
    return $t
}

# --- Checks that change nothing -------------------------------------------
Step 'Checking this PC and the files (changes nothing)'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Test 'Run this from a normal PowerShell, not "Run as administrator". Detent asks for permission itself.'
}
foreach ($f in 'detent.exe', 'detent-helper.exe') {
    if (-not (Test-Path $f)) { Stop-Test "$f is missing: copy it next to this script (see docs/FIRST_INSTALL_TEST.md)." }
}
if (Test-Path .\SHA256SUMS) {
    foreach ($line in Get-Content .\SHA256SUMS) {
        $h, $f = $line -split '\s+', 2
        $f = $f.TrimStart('*')
        if ((Test-Path $f) -and (Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne $h.ToLower()) {
            Stop-Test "$f does not match SHA256SUMS; copy the files again."
        }
    }
    Write-Host 'Files match SHA256SUMS.'
} else {
    Write-Host 'No SHA256SUMS next to the script; skipping the checksum check.' -ForegroundColor Yellow
}
if (Get-Process detent, detent-helper, detent-app -ErrorAction SilentlyContinue) {
    Stop-Test 'Detent is already running (detent.exe / detent-helper.exe / the app). Close it and wait a minute, then try again.'
}
$sp = $null
$SteelSeries = 'VID_1038'

if (-not $Undo) {
    # --- What is there now ----------------------------------------------------
    Step 'Reading the drivers now (changes nothing)'
    $before = Detent-Json @('scan') "scan-before-$stamp.json"
    if ($before.code -ne 0) { Stop-Test "detent scan failed (exit $($before.code)): $($before.text)" }
    $extBefore = Extension-Packages "extension-packages-before-$stamp.txt"
    $dev = @($before.doc.data.devices | Where-Object { $_.id -match $SteelSeries })
    Write-Host "SteelSeries devices: $($dev.Count) (details in out\scan-before-$stamp.json)"

    Step 'Asking Windows Update and the other sources what is new (changes nothing; takes up to a minute)'
    $up = Detent-Json @('updates') "updates-$stamp.json"
    if ($up.code -ne 0) { Stop-Test "detent updates failed (exit $($up.code)): $($up.text)" }
    $all = @($up.doc.data.updates)
    Write-Host "Detent offers $($all.Count) update(s):"
    foreach ($u in $all) { Write-Host ("  {0}: {1} {2} -> {3} ({4}, {5})" -f $u.id, $u.device_name, $u.installed_version, $u.version, $u.source, $u.reason) }
    $pick = @($all | Where-Object { $_.source -eq 'windows_update' -and "$($_.provider) $($_.title)" -match 'SteelSeries' })
    if ($pick.Count -ne 1) {
        Stop-Test "Expected exactly one SteelSeries driver from Windows Update, found $($pick.Count). Nothing was installed."
    }
    $u = $pick[0]
    Write-Host ''
    Write-Host 'The ONE driver this test installs:' -ForegroundColor Green
    Write-Host "  Device:   $($u.device_name) ($($u.device_id))"
    Write-Host "  Driver:   $($u.title)"
    Write-Host "  Provider: $($u.provider), version $($u.version), dated $($u.date), signed: $($u.signer)"
    Write-Host "  Now:      $(if ($u.installed_version) { $u.installed_version } else { 'no extension driver from this provider yet' })"
    Write-Host "  Why:      $($u.reason); id $($u.id)"

    # --- Restore point --------------------------------------------------------
    Step 'Restore point first (Windows asks for administrator permission)'
    Write-Host 'A second PowerShell window opens as administrator, makes a restore point'
    Write-Host 'named "Before Detent first install" and closes. Windows makes at most one'
    Write-Host 'restore point per 24 hours; if one exists from today, that one is used.'
    $rpOut = Join-Path $Dir "out\restore-point-$stamp.txt"
    $rpScript = @"
`$ErrorActionPreference = 'Continue'
try {
    Checkpoint-Computer -Description 'Before Detent first install' -RestorePointType MODIFY_SETTINGS -WarningVariable w
    "checkpoint: done `$w" | Out-File -Encoding utf8 '$rpOut'
} catch {
    "checkpoint: FAILED `$(`$_.Exception.Message)" | Out-File -Encoding utf8 '$rpOut'
}
Get-ComputerRestorePoint | Sort-Object SequenceNumber | Select-Object -Last 3 | ForEach-Object {
    "point: `$(`$_.SequenceNumber) | `$(`$_.Description) | `$(`$_.ConvertToDateTime(`$_.CreationTime).ToString('o'))"
} | Out-File -Append -Encoding utf8 '$rpOut'
"@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($rpScript))
    try {
        Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile', '-EncodedCommand', $enc -ErrorAction Stop
    } catch {
        Stop-Test 'Administrator permission for the restore point was not given. Nothing was installed.'
    }
    $rp = if (Test-Path $rpOut) { Get-Content $rpOut } else { @() }
    $rp | ForEach-Object { Write-Host "  $_" }
    $points = @($rp | Where-Object { $_ -like 'point:*' })
    $recent = $points | Where-Object {
        $t = ($_ -split '\|')[2].Trim()
        try { ((Get-Date) - [datetime]::Parse($t)).TotalHours -lt 24 } catch { $false }
    }
    if (-not $recent) {
        Stop-Test 'No restore point from the last 24 hours. Turn on System Protection for drive C: (Control Panel > System > System protection > Configure), then run this again.'
    }
    Write-Host 'Restore point OK.' -ForegroundColor Green

    # --- The install ----------------------------------------------------------
    Step 'Install'
    Write-Host 'Next: Windows asks for permission for "Detent helper", then Detent''s own'
    Write-Host 'window lists exactly this one driver. Check it, then click Install'
    Write-Host '(or Cancel to stop; nothing is installed then).'
    $answer = Read-Host 'Type YES to start'
    if ($answer -ne 'YES') { Stop-Test 'You did not type YES.' }
    & .\detent.exe install $u.id 2>&1 | Tee-Object -FilePath "out\install-$stamp.txt"
    $installCode = $LASTEXITCODE
    Write-Host "detent install exit code: $installCode (0 = installed, 3 = failed, 4 = declined/cancelled)"

    # --- What changed ---------------------------------------------------------
    Step 'Reading the drivers again (changes nothing)'
    $after = Detent-Json @('scan') "scan-after-install-$stamp.json"
    $extAfter = Extension-Packages "extension-packages-after-install-$stamp.txt"
    $hist = Detent-Json @('history') "history-after-install-$stamp.json"
    $entry = @($hist.doc.data.entries) | Select-Object -First 1
    if ($entry) {
        Write-Host "Journal entry $($entry.id) ($($entry.kind)), restore point: $($entry.restore_point.status)"
        foreach ($i in @($entry.items)) {
            $b = if ($i.before) { "$($i.before.inf_name) $($i.before.provider) $($i.before.version)" } else { 'none' }
            $a = if ($i.after) { "$($i.after.inf_name) $($i.after.provider) $($i.after.version)" } else { 'none' }
            Write-Host "  $($i.device_name): $($i.outcome)  before: $b  after: $a"
        }
    } else {
        Write-Host 'The journal has no entry (nothing reached the install step).' -ForegroundColor Yellow
    }
    $new = Compare-Object ($extBefore -split "`r?`n") ($extAfter -split "`r?`n") | Where-Object SideIndicator -eq '=>'
    Write-Host "Extension packages added to the driver store: $(@($new | Where-Object { $_.InputObject -match 'Published Name' }).Count)"
    $new | ForEach-Object { Write-Host "  $($_.InputObject)" }
    Write-Host ''
    Write-Host 'Done. Check that the SteelSeries device still works (GG / Sonar open, headset audio).'
    Write-Host 'To undo it later:  powershell -ExecutionPolicy Bypass -File .\first-real-install.ps1 -Undo'
} else {
    # --- Undo -----------------------------------------------------------------
    Step 'What Detent changed (changes nothing)'
    $hist = Detent-Json @('history') "history-before-undo-$stamp.json"
    if ($hist.code -ne 0) { Stop-Test "detent history failed (exit $($hist.code)): $($hist.text)" }
    $last = $hist.doc.data.last_undoable
    if (-not $last) { Stop-Test 'Detent''s journal has nothing to undo.' }
    $entry = @($hist.doc.data.entries) | Where-Object { $_.id -eq $last }
    Write-Host "Undo will roll back journal entry $last :"
    foreach ($i in @($entry.items)) {
        $b = if ($i.before) { "$($i.before.provider) $($i.before.version)" } else { 'none' }
        $a = if ($i.after) { "$($i.after.inf_name) $($i.after.provider) $($i.after.version)" } else { 'none' }
        Write-Host "  $($i.device_name): now $a, back to $b"
    }
    $extBefore = Extension-Packages "extension-packages-before-undo-$stamp.txt"
    Write-Host ''
    Write-Host 'Windows may ask for permission for "Detent helper" again, then Detent''s'
    Write-Host 'window asks you to confirm the rollback.'
    $answer = Read-Host 'Type YES to undo'
    if ($answer -ne 'YES') { Stop-Test 'You did not type YES.' }
    & .\detent.exe undo $last 2>&1 | Tee-Object -FilePath "out\undo-$stamp.txt"
    Write-Host "detent undo exit code: $LASTEXITCODE (0 = undone)"
    Step 'Reading the drivers again (changes nothing)'
    Detent-Json @('scan') "scan-after-undo-$stamp.json" | Out-Null
    $extAfter = Extension-Packages "extension-packages-after-undo-$stamp.txt"
    Detent-Json @('history') "history-after-undo-$stamp.json" | Out-Null
    $gone = Compare-Object ($extBefore -split "`r?`n") ($extAfter -split "`r?`n") | Where-Object SideIndicator -eq '<='
    Write-Host "Extension packages removed from the driver store: $(@($gone | Where-Object { $_.InputObject -match 'Published Name' }).Count)"
    $gone | ForEach-Object { Write-Host "  $($_.InputObject)" }
    Write-Host ''
    Write-Host 'Check that the SteelSeries device still works. If anything is wrong, use the'
    Write-Host 'restore point: Start > "Create a restore point" > System Restore.'
}
# The helper has no console; its log (readable by users) explains any failure.
$log = Join-Path $env:ProgramData 'Detent\helper.log'
if (Test-Path $log) { Copy-Item $log "out\helper-$stamp.log" }
Write-Host 'Everything seen is in the .\out\ folder.'
Stop-Transcript | Out-Null
