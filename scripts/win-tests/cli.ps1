# Read-only checks for detent.exe on a real Windows PC (WORKPLAN section 4).
#
# Fake-data commands, the real device inventory (detent-wu), the Windows
# Update search, history, read-only MCP over stdio, and that installs are
# refused when detent-helper.exe isn't next to detent.exe. Installs nothing, rolls nothing
# back, changes no settings, needs no admin rights. Run in a normal PowerShell:
#
#   mkdir C:\detent-test\cli -Force; cd C:\detent-test\cli
#   scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/cli/* .
#   powershell -ExecutionPolicy Bypass -File .\cli.ps1
#
# Outputs go to .\out\ (device names, ids and driver versions of this PC; no
# personal files). Copy them back with:
#   scp .\out\* t3dev@basement-server:/srv/t3/repos/detent/dist/windows/cli/results/

$ErrorActionPreference = 'Stop'
# detent writes UTF-8 (e.g. an arrow in "566.36 -> 581.42"); decode it as such.
# Keep this file ASCII-only: Windows PowerShell 5.1 reads BOM-less files as cp1252.
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location $PSScriptRoot
$failures = 0
function Check($name, $ok, $detail = '') {
    if ($ok) { Write-Host "PASS  $name  $detail" }
    else { Write-Host "FAIL  $name  $detail"; $script:failures++ }
}
# Runs detent.exe, returns @{ code; out } (stdout as text). stderr goes to a file.
function Detent([string[]]$argv, [string]$errFile = 'out\stderr.txt') {
    # Windows PowerShell turns native stderr lines into errors; don't stop on them.
    $ErrorActionPreference = 'Continue'
    $out = & .\detent.exe @argv 2> $errFile | Out-String
    return @{ code = $LASTEXITCODE; out = $out }
}

New-Item -ItemType Directory -Force out | Out-Null

# 0. The binary is the one that was built, and we're not elevated.
$want = ((Get-Content .\SHA256SUMS) -split '\s+')[0].ToLower()
$have = (Get-FileHash .\detent.exe -Algorithm SHA256).Hash.ToLower()
Check 'sha256 matches SHA256SUMS' ($want -eq $have)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check 'running as standard user (not elevated)' (-not $isAdmin)

# 1. Fake data: the WORKPLAN's `detent.exe updates --fake`.
$r = Detent @('updates', '--fake')
$r.out | Out-File -Encoding utf8 out\updates-fake.txt
Check 'updates --fake: exit 0' ($r.code -eq 0) "($($r.code))"
Check 'updates --fake: five updates' ($r.out -match '5 updates') ($r.out -split "`n")[0]
Check 'updates --fake: shows the GPU' ($r.out -match 'NVIDIA GeForce RTX 4070\s+566\.36 \u2192 581\.42')

$r = Detent @('updates', '--fake=300', '--json')
$doc = $r.out | ConvertFrom-Json
Check 'updates --fake=300 --json: 300 updates, schema 1' ($r.code -eq 0 -and $doc.schema_version -eq 1 -and $doc.data.updates.Count -eq 300) "($($doc.data.updates.Count))"

$r = Detent @('install', '--all', '--fake', '--json')
$lines = $r.out -split "`r?`n" | Where-Object { $_ }
$last = $lines[-1] | ConvertFrom-Json
Check 'install --all --fake --json: JSON lines, 5 installed' ($r.code -eq 0 -and $last.kind -eq 'install' -and $last.data.summary.installed -eq 5) "($($lines.Count) lines, exit $($r.code))"

# 2. The real inventory: `detent.exe scan --json` (fast, no network).
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Detent @('scan', '--json') 'out\scan-stderr.txt'
$sw.Stop()
$r.out | Out-File -Encoding utf8 out\scan.json
$scan = $null
try { $scan = $r.out | ConvertFrom-Json } catch {}
Check 'scan --json: exit 0' ($r.code -eq 0) "($($r.code)) $(Get-Content out\scan-stderr.txt -Raw)"
Check 'scan --json: valid envelope' ($scan -and $scan.schema_version -eq 1 -and $scan.kind -eq 'scan' -and $scan.backend -eq 'windows')
Check 'scan --json: under 10 s' ($sw.ElapsedMilliseconds -lt 10000) "($($sw.ElapsedMilliseconds) ms)"
if ($scan) {
    $devs = $scan.data.devices
    Check 'scan: devices found' ($devs.Count -gt 20) "($($devs.Count))"
    Check 'scan: untrusted_fields names device names' ($scan.untrusted_fields -contains 'data.devices[].name')
    $gpu = $devs | Where-Object { $_.hardware_ids -match '^PCI\\VEN_10DE&DEV_' } | Select-Object -First 1
    Check 'scan: NVIDIA GPU present with a driver' ($gpu -and $gpu.driver) "$($gpu.name) $($gpu.driver.version)"
    if ($gpu) {
        $winver = (Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -eq $gpu.id }).DriverVersion
        Check 'scan: GPU version equals WMI DriverVersion' ($winver -and ([version]$winver -eq [version]$gpu.driver.version)) "(WMI $winver)"
    }
    $cats = ($devs | Group-Object category | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    Write-Host "      categories: $cats"
}
$r = Detent @('scan')
$r.out | Out-File -Encoding utf8 out\scan.txt
Check 'scan (human): exit 0, grouped' ($r.code -eq 0 -and $r.out -match '(?m)^Display\r?$')

# 3. Windows Update search (tens of seconds; standard user is enough).
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Detent @('updates', '--json') 'out\updates-stderr.txt'
$sw.Stop()
$r.out | Out-File -Encoding utf8 out\updates.json
$upd = $null
try { $upd = $r.out | ConvertFrom-Json } catch {}
Check 'updates --json: exit 0' ($r.code -eq 0) "($($r.code), $([int]$sw.Elapsed.TotalSeconds) s) $($upd.data.message)"
if ($upd -and $upd.kind -eq 'updates') {
    Write-Host "      $($upd.data.updates.Count) offered, $($upd.data.not_offered.Count) not offered, $($upd.data.warnings.Count) warnings"
    foreach ($u in $upd.data.updates) { Write-Host "      offered: $($u.device_name): $($u.installed_version) -> $($u.version) [$($u.id)]" }
    foreach ($n in $upd.data.not_offered) { Write-Host "      not offered: $($n.id) ($($n.reason))" }
}
$r = Detent @('updates')
$r.out | Out-File -Encoding utf8 out\updates.txt

# 4. History: readable without admin (empty if nothing was installed).
$r = Detent @('history', '--json')
$h = $null; try { $h = $r.out | ConvertFrom-Json } catch {}
Check 'history --json: exit 0, history document' ($r.code -eq 0 -and $h.kind -eq 'history') "($($r.code), $($h.data.entries.Count) entries)"

# 5. This folder has no detent-helper.exe, so installing must fail cleanly
#    (exit 6) before anything starts. Nothing is installed. The helper path
#    itself is tested by cli-helper.ps1 in its own folder.
$r = Detent @('install', '--all', '--json')
$r.out | Out-File -Encoding utf8 out\install-refused.jsonl
# JSON lines: the last line is the result or error. @() keeps a single line an array.
$e = $null; try { $e = @($r.out -split "`r?`n" | Where-Object { $_ })[-1] | ConvertFrom-Json } catch {}
Check 'install --all: refused, exit 6 (unavailable) or 0 (nothing offered)' (($r.code -eq 6 -and $e.data.error -eq 'unavailable') -or ($r.code -eq 0)) "($($r.code)) $($e.data.message)"
$r = Detent @('undo', '--json')
Check 'undo: exit 5 (nothing to undo) or 6 (unavailable)' ($r.code -in @(5, 6)) "($($r.code))"

# 6. MCP over stdio, read-only: initialize, list tools, call scan.
$psi = New-Object Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path .\detent.exe).Path
$psi.Arguments = 'mcp'
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$p = [Diagnostics.Process]::Start($psi)
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli.ps1","version":"1"}}}')
$init = $p.StandardOutput.ReadLine() | ConvertFrom-Json
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":2,"method":"tools/list"}')
$list = $p.StandardOutput.ReadLine() | ConvertFrom-Json
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan","arguments":{}}}')
$call = $p.StandardOutput.ReadLine() | ConvertFrom-Json
$p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"install_updates","arguments":{"all":true}}}')
$refused = $p.StandardOutput.ReadLine() | ConvertFrom-Json
$p.StandardInput.Close()
if (-not $p.WaitForExit(10000)) { $p.Kill() }
Check 'mcp: initialize' ($init.result.serverInfo.name -eq 'detent')
$names = ($list.result.tools | ForEach-Object { $_.name }) -join ','
Check 'mcp: four read-only tools' ($names -eq 'scan,list_updates,get_device,list_history') "($names)"
Check 'mcp: scan returns real devices' ($call.result.structuredContent.data.devices.Count -gt 20) "($($call.result.structuredContent.data.devices.Count))"
Check 'mcp: install_updates refused without --allow-install' ($refused.error.code -eq -32602)
Check 'mcp: exits when stdin closes' ($p.HasExited)

Write-Host ''
if ($failures -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$failures FAILED" }
exit $failures
