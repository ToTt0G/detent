# Backend integration checks (read-only) on the Windows PC.
#
# Installs NOTHING and needs NO admin rights:
#   1. pkg-check facts       Windows build, SMBIOS chassis type, manufacturer
#   2. pkg-check extensions  extension INFs per device (raw ids + parsed)
#   3. pkg-check verify      WinVerifyTrust of driver packages already in the
#                            driver store (NVIDIA display driver and a few
#                            small ones), then of a tampered COPY in %TEMP%
#                            (must fail)
#   4. accessibility         the helper's confirmation window in
#                            --fake --test-unelevated mode, inspected with
#                            native UI Automation (uia_dump.exe), Cancel
#                            pressed through InvokePattern
#   5. wu-probe readback     uses the NVIDIA GPU, not ROOT\DISPLAY
#
# Setup (NON-elevated PowerShell, interactive desktop):
#   mkdir C:\detent-test\integ-a -Force
#   scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/integ-a/* C:\detent-test\integ-a\
#   powershell -ExecutionPolicy Bypass -File C:\detent-test\integ-a\integ-a.ps1
# Results: C:\detent-test\integ-a\out\ (copy back with scp).

param([string]$Dir = $PSScriptRoot)
if (-not $Dir) { $Dir = 'C:\detent-test\integ-a' }
$ErrorActionPreference = 'Continue'
Set-Location $Dir
New-Item -ItemType Directory -Force out | Out-Null
$script:failures = 0
function Result([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "PASS $name $detail" } else { $script:failures++; Write-Host "FAIL $name $detail" }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'FAIL run this from a NON-elevated PowerShell'; exit 100
}
if (Get-Process detent, detent-app, detent-helper -ErrorAction SilentlyContinue) {
    Write-Host 'FAIL another Detent program is running (detent, detent-app or detent-helper); close it, tests must run one at a time'; exit 101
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

# 0. Binaries match SHA256SUMS.
foreach ($line in Get-Content .\SHA256SUMS) {
    $h, $f = $line -split '\s+', 2
    $f = $f.TrimStart('*')
    if (Test-Path $f) {
        Result "sha256 $f" ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -eq $h.ToLower())
    }
}

# 1. Facts.
$facts = .\pkg-check.exe facts
$facts | Out-File -Encoding utf8 out\facts.json
$f = $facts | ConvertFrom-Json
$wmiBuild = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
$wmiChassis = @((Get-CimInstance Win32_SystemEnclosure).ChassisTypes)
$wmiMaker = (Get-CimInstance Win32_ComputerSystem).Manufacturer
Result 'facts: build equals WMI' ($f.build -eq $wmiBuild) "($($f.build) vs $wmiBuild)"
Result 'facts: chassis types equal WMI' ((@($f.chassis_types) -join ',') -eq ($wmiChassis -join ',')) "($($f.chassis_types -join ',') vs $($wmiChassis -join ','); laptop=$($f.laptop))"
Result 'facts: manufacturer equals WMI' ("$($f.manufacturer)".Trim() -eq "$wmiMaker".Trim()) "($($f.manufacturer) vs $wmiMaker)"

# 2. Extensions.
.\pkg-check.exe extensions | Out-File -Encoding utf8 out\extensions.json
$x = Get-Content out\extensions.json -Raw | ConvertFrom-Json
$rawCount = @($x.raw).Count; $parsedCount = @($x.parsed).Count
Write-Host "  devices with ExtendedConfigurationIds: $rawCount; parsed with extensions: $parsedCount"
$pnp = (pnputil /enum-drivers /class Extension 2>$null) -join "`n"
$pnpCount = ([regex]::Matches($pnp, 'Published Name')).Count
Write-Host "  pnputil extension packages in the store: $pnpCount"
Result 'extensions: every device with config ids is parsed' ($rawCount -eq $parsedCount) "(raw $rawCount, parsed $parsedCount)"
$withProvider = @($x.parsed | ForEach-Object { $_.extensions } | Where-Object { $_.provider -and $_.version })
$allExt = @($x.parsed | ForEach-Object { $_.extensions })
Result 'extensions: provider and version read from the INF' ($allExt.Count -eq 0 -or $withProvider.Count -eq $allExt.Count) "($($withProvider.Count)/$($allExt.Count))"

# 3. Signature checks on packages already in the driver store.
$repo = "$env:WINDIR\System32\DriverStore\FileRepository"
$nv = Get-ChildItem $repo -Directory -Filter 'nv_dispi.inf_amd64_*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$results = @()
if ($nv) {
    $o = .\pkg-check.exe verify "$($nv.FullName)\nv_dispi.inf"
    $results += $o
    $r = $o | ConvertFrom-Json
    Result 'verify: NVIDIA display driver in the store passes' ($r.ok -eq $true) "($o)"
    Result 'verify: NVIDIA signer is WHQL (from the certificate)' ($r.signer -eq 'whql') "($($r.signer))"
    Write-Host "  NVIDIA: $($r.members) files checked, $(@($r.missing).Count) named by the INF but not in the package"
} else { Result 'verify: NVIDIA package found in the store' $false }
# A few small third-party packages, smallest first: only packages whose INF
# names a catalog that is in the folder (inbox INFs have none; they are
# signed through the system catalogs instead).
$small = Get-ChildItem $repo -Directory | ForEach-Object {
    $inf = Get-ChildItem $_.FullName -Filter *.inf -File | Select-Object -First 1
    if ($inf) {
        $cat = Select-String -Path $inf.FullName -Pattern '^\s*CatalogFile(\.NTamd64)?\s*=\s*([^;\s]+)' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cat -and (Test-Path (Join-Path $_.FullName $cat.Matches[0].Groups[2].Value))) {
            $size = (Get-ChildItem $_.FullName -Recurse -File | Measure-Object Length -Sum).Sum
            [pscustomobject]@{ Dir = $_.FullName; Inf = $inf.FullName; Size = $size }
        }
    }
} | Where-Object { $_.Dir -notmatch '\\nv_' } | Sort-Object Size | Select-Object -First 40
Write-Host "  third-party store packages with a catalog: $(@($small).Count) (checking up to 8)"
$checked = 0; $passed = 0; $vendorOnly = 0; $tamperDir = $null
foreach ($p in $small) {
    $o = .\pkg-check.exe verify $p.Inf
    $results += $o
    $r = $o | ConvertFrom-Json
    if ($r.stage -eq 'members') { continue }   # e.g. an inbox INF without CatalogFile
    $checked++
    if ($r.ok) { $passed++; if (-not $tamperDir) { $tamperDir = $p } }
    # Older packages signed only by their vendor (cross-signed, not by
    # Microsoft) are refused by the driver policy on purpose: Detent only
    # installs Microsoft-signed drivers. That answer is right for them.
    elseif ("$($r.error)" -match '0x800B0109') { $vendorOnly++ }
    if ($checked -ge 8) { break }
}
$results | Out-File -Encoding utf8 out\verify.jsonl
Result 'verify: store packages pass (or are vendor-only signed, refused on purpose)' ($passed -gt 0 -and $passed + $vendorOnly -eq $checked) "($passed passed, $vendorOnly vendor-only, of $checked)"
if ($tamperDir) {
    $copy = Join-Path $env:TEMP 'detent-tamper-test'
    Remove-Item $copy -Recurse -Force -ErrorAction SilentlyContinue
    Copy-Item $tamperDir.Dir $copy -Recurse
    $infCopy = Join-Path $copy (Split-Path $tamperDir.Inf -Leaf)
    $o1 = .\pkg-check.exe verify $infCopy
    Result 'verify: an untouched copy still passes' (($o1 | ConvertFrom-Json).ok -eq $true) "($o1)"
    Add-Content -Path $infCopy -Value '; tampered'
    $o2 = .\pkg-check.exe verify $infCopy
    Result 'verify: a tampered INF fails' (($o2 | ConvertFrom-Json).ok -eq $false) "($o2)"
    "$o1`n$o2" | Out-File -Encoding utf8 out\tamper.txt
    Remove-Item $copy -Recurse -Force -ErrorAction SilentlyContinue
}

# 4. Accessibility of the confirmation window (fake, unelevated helper).
Remove-Item "$env:TEMP\detent-helper-fake" -Recurse -Force -ErrorAction SilentlyContinue
$probe = Start-Process "$Dir\pipe_probe.exe" -ArgumentList 'install' -PassThru -NoNewWindow -RedirectStandardOutput "$Dir\out\probe-a11y.txt"
$hp = Get-HelperPid 60
Result 'a11y: test helper started' ($hp -ne 0) "pid=$hp"
$dump = .\uia_dump.exe --wait 60 --pid $hp
$dump | Out-File -Encoding utf8 out\uia-dump.txt
$buttons = @($dump | Where-Object { $_ -match '^ELEMENT' -and $_ -match 'invoke=true' })
Write-Host ($dump -join "`n")
Result 'a11y: window found by UI Automation' ("$($dump[0])" -match '^WINDOW') "$($dump[0])"
$install = $dump | Where-Object { $_ -match 'name="Install"' } | Select-Object -First 1
$cancel = $dump | Where-Object { $_ -match 'name="Cancel"' } | Select-Object -First 1
Result 'a11y: Install is a button with Invoke' ($install -match 'id=50000' -and $install -match 'invoke=true') "$install"
Result 'a11y: Cancel is a button with Invoke' ($cancel -match 'id=50000' -and $cancel -match 'invoke=true') "$cancel"
$inv = .\uia_dump.exe --wait 5 --pid $hp --invoke Cancel | Select-Object -Last 1
Result 'a11y: Cancel pressed through InvokePattern' ($LASTEXITCODE -eq 0 -and "$inv" -cmatch '^INVOKED ') "$inv"
if (-not $probe.WaitForExit(60000)) { $probe.Kill() }
$out = Get-Content "$Dir\out\probe-a11y.txt" -Raw
Result 'a11y: helper saw the Cancel' ($out -match 'chose Cancel') ''
# Close a window left open (if Invoke failed) so the helper can exit.
Get-Process detent-helper -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Dir*" } | Stop-Process -Force

# 5. wu-probe read-back device.
.\wu-probe.exe --no-wu | Out-File -Encoding utf8 out\probe-inventory.json
$inv = Get-Content out\probe-inventory.json -Raw | ConvertFrom-Json
Result 'wu-probe: readback uses the NVIDIA GPU' ("$($inv.readback.device)" -match '^PCI\\VEN_10DE&') "$($inv.readback.device)"
Result 'wu-probe: readback equals inventory' ($inv.readback.matches_inventory -eq $true)

Write-Host "DONE failures=$script:failures"
exit $script:failures
