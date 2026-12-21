# Read-only checks for detent-wu on a real Windows PC (WORKPLAN §1).
#
# Runs wu-probe.exe (inventory, bound-driver read-back, Windows Update search,
# search cancellation) and prints PASS/FAIL per check. Installs nothing,
# changes no settings, needs no admin rights. Run in a normal PowerShell:
#
#   mkdir C:\detent-test\wu -Force; cd C:\detent-test\wu
#   scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/wu/* .
#   scp t3dev@basement-server:/srv/t3/repos/detent/scripts/win-tests/wu.ps1 .
#   powershell -ExecutionPolicy Bypass -File .\wu.ps1
#
# Outputs go to .\out\ (probe JSON: device names, ids and driver versions of
# this PC; no personal files). Copy them back with:
#   scp .\out\* t3dev@basement-server:/srv/t3/repos/detent/dist/windows/wu/results/

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$failures = 0
function Check($name, $ok, $detail = '') {
    if ($ok) { Write-Host "PASS  $name  $detail" }
    else { Write-Host "FAIL  $name  $detail"; $script:failures++ }
}

# 0. The binary is the one that was built.
$want = ((Get-Content .\SHA256SUMS) -split '\s+')[0].ToLower()
$have = (Get-FileHash .\wu-probe.exe -Algorithm SHA256).Hash.ToLower()
Check 'sha256 matches SHA256SUMS' ($want -eq $have)

New-Item -ItemType Directory -Force out | Out-Null
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check 'running as standard user (not elevated)' (-not $isAdmin)
Write-Host "wuauserv: $((Get-Service wuauserv).Status) / $((Get-Service wuauserv).StartType)"

# 1. Inventory only: fast, no network.
$sw = [Diagnostics.Stopwatch]::StartNew()
.\wu-probe.exe --no-wu --raw | Out-File -Encoding utf8 out\probe-inventory.json
$code = $LASTEXITCODE; $sw.Stop()
$inv = Get-Content out\probe-inventory.json -Raw | ConvertFrom-Json
Check 'inventory: exit code 0' ($code -eq 0) "($code)"
Check 'inventory: under 5 s' ($inv.inventory.elapsed_ms -lt 5000) "(probe $($inv.inventory.elapsed_ms) ms, wall $($sw.ElapsedMilliseconds) ms)"
Check 'inventory: devices found' ($inv.inventory.devices -gt 20) "($($inv.inventory.devices) devices, $($inv.inventory.with_driver) with driver, $($inv.inventory.with_problem) with problem)"
Check 'inventory: no device skipped for bad ids' ($inv.skipped_devices.Count -eq 0) "($($inv.skipped_devices.Count))"
$gpu = $inv.inventory.items | Where-Object { $_.hardware_ids -match '^PCI\\VEN_10DE&DEV_' } | Select-Object -First 1
Check 'inventory: NVIDIA GPU present' ($null -ne $gpu) "$($gpu.name)"
if ($gpu) {
    $d = $gpu.installed
    Check 'gpu: bound driver read' ($null -ne $d) "$($d.inf_name) $($d.provider) $($d.version) $($d.date)"
    Check 'gpu: signer known and Microsoft-signed' ($d.signer -in @('whql', 'inbox')) "($($d.signer))"
    Check 'gpu: match rank known' ($null -ne $d.match_rank) "($($d.match_rank | ConvertTo-Json -Compress))"
    Check 'gpu: version and date parsed' ($d.version -and $d.date)
    $winver = (Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -eq $gpu.instance_id }).DriverVersion
    Check 'gpu: version equals WMI DriverVersion' ($winver -and ([version]$winver -eq [version]$d.version)) "(WMI $winver)"
}
# The read-back must use the real GPU (PCI\VEN_10DE...), not a virtual
# ROOT\DISPLAY adapter that happens to be listed first.
Check 'readback uses the NVIDIA GPU' ($gpu -and $inv.readback.device -eq $gpu.instance_id) "$($inv.readback.device)"
Check 'readback equals inventory' ($inv.readback.matches_inventory -eq $true) "$($inv.readback.device)"
Check 'unknown device reads as absent' ($inv.unknown_device.reads_as_absent -eq $true) "$($inv.unknown_device.error | ConvertTo-Json -Compress)"
$oem = $inv.inventory.items | Where-Object { $_.installed.inf_name -like 'oem*' }
$unknown = $oem | Where-Object { $_.installed.signer -eq 'unknown' }
Check 'oem drivers: signer known for all' ($unknown.Count -eq 0) "($($oem.Count) oem, $($unknown.Count) unknown: $(($unknown | ForEach-Object { $_.installed.inf_name }) -join ', '))"

# 2. Windows Update search (tens of seconds; standard user is enough).
$sw = [Diagnostics.Stopwatch]::StartNew()
.\wu-probe.exe --raw | Out-File -Encoding utf8 out\probe-wu.json
$code = $LASTEXITCODE; $sw.Stop()
$wu = Get-Content out\probe-wu.json -Raw | ConvertFrom-Json
Check 'wu: exit code 0' ($code -eq 0) "($code)"
Check 'wu: no search errors' ($wu.windows_update.errors.Count -eq 0) "$($wu.windows_update.errors | ConvertTo-Json -Compress)"
Write-Host "      search took $($wu.windows_update.elapsed_ms) ms; $($wu.raw_driver_updates.Count) driver updates; $($wu.windows_update.candidates.Count) candidates"
foreach ($u in $wu.raw_driver_updates) { Write-Host "      update: $($u.title) [$($u.hardware_id)]" }
Check 'wu: every update matched a device' ($wu.unmatched_updates.Count -eq 0) "$($wu.unmatched_updates -join '; ')"
$noVersion = $wu.windows_update.candidates | Where-Object { -not $_.version }
Check 'wu: version parsed from every title' ($noVersion.Count -eq 0) "$(($noVersion | ForEach-Object { $_.title }) -join '; ')"
$noDate = $wu.windows_update.candidates | Where-Object { -not $_.date }
Check 'wu: date for every candidate' ($noDate.Count -eq 0)

# 3. Dropping a running search aborts it; WUA keeps working.
.\wu-probe.exe --no-wu --cancel-after-ms 3000 | Out-File -Encoding utf8 out\probe-cancel.json
$code = $LASTEXITCODE
$c = (Get-Content out\probe-cancel.json -Raw | ConvertFrom-Json).cancel_test
Check 'cancel: exit code 0' ($code -eq 0) "($code)"
Check 'cancel: next search works' ($null -ne $c.next_search_updates) "($($c.next_search_ms) ms, $($c.next_search_updates) updates, error $($c.next_search_error | ConvertTo-Json -Compress))"

Write-Host ''
if ($failures -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$failures FAILED" }
exit $failures
