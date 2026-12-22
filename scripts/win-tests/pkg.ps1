# Packaging + updater checks on a real Windows PC. Installs nothing, needs no
# admin, changes nothing outside the folder it runs in.
#
#   mkdir C:\detent-test\pkg; cd C:\detent-test\pkg
#   scp you@build-host:detent/dist/windows/pkg/* .
#   powershell -ExecutionPolicy Bypass -File .\pkg.ps1 -Version 0.2.2
#
# Expects in the current folder: detent-app.exe, detent.exe, detent-helper.exe,
# update-selftest.exe (debug build: trusts the dev feed key), Detent-<v>-full.nupkg,
# releases.win.json and releases.win.json.minisig (signed with the dev key).
# Prints one PASS/FAIL line per check and a summary; exit code = failures.

param([string]$Version = "0.2.2")

$ErrorActionPreference = "Continue"
$script:fail = 0
$script:pass = 0
function Check([string]$name, [bool]$ok, [string]$detail = "") {
    if ($ok) { $script:pass++; Write-Host "PASS $name $detail" }
    else { $script:fail++; Write-Host "FAIL $name $detail" -ForegroundColor Red }
}

$here = (Get-Location).Path
$exes = @("detent-app.exe", "detent.exe", "detent-helper.exe")

# --- 1. Version resources -----------------------------------------------------
foreach ($e in $exes) {
    $p = Join-Path $here $e
    if (-not (Test-Path $p)) { Check "exists $e" $false; continue }
    $vi = (Get-Item $p).VersionInfo
    Check "version-info $e FileDescription" ($vi.FileDescription -eq "Detent") "'$($vi.FileDescription)'"
    Check "version-info $e ProductName" ($vi.ProductName -eq "Detent") "'$($vi.ProductName)'"
    Check "version-info $e CompanyName" ($vi.CompanyName -eq "The Detent project") "'$($vi.CompanyName)'"
    Check "version-info $e ProductVersion" ($vi.ProductVersion -eq $Version) "'$($vi.ProductVersion)'"
    Check "version-info $e OriginalFilename" ($vi.OriginalFilename -eq $e) "'$($vi.OriginalFilename)'"
    $fv = "{0}.{1}.{2}" -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart
    Check "version-info $e FILEVERSION" ($Version.StartsWith($fv)) "$fv"
}

# --- 2. Manifests (embedded as UTF-8 text in the resource section) -------------
function Get-Manifest([string]$path) {
    $text = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($path))
    $m = [regex]::Match($text, '<assembly[\s\S]*?</assembly>')
    if ($m.Success) { $m.Value } else { "" }
}
$expect = @{ "detent-app.exe" = "asInvoker"; "detent.exe" = "asInvoker"; "detent-helper.exe" = "requireAdministrator" }
foreach ($e in $exes) {
    $p = Join-Path $here $e
    if (-not (Test-Path $p)) { continue }
    $man = Get-Manifest $p
    $lvl = [regex]::Match($man, 'requestedExecutionLevel\s+level="(\w+)"').Groups[1].Value
    Check "manifest $e level" ($lvl -eq $expect[$e]) "'$lvl'"
    Check "manifest $e PerMonitorV2" ($man -match 'PerMonitorV2') ""
    if ($e -ne "detent-app.exe") {  # the app uses GPUI's manifest (no longPathAware)
        Check "manifest $e longPathAware" ($man -match '<longPathAware[^>]*>true') ""
    }
}

# --- 3. Icons -----------------------------------------------------------------
Add-Type -Namespace Detent -Name Shell -MemberDefinition @'
[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
public static extern uint ExtractIconEx(string file, int index, System.IntPtr[] large, System.IntPtr[] small, uint n);
'@
foreach ($e in $exes) {
    $p = Join-Path $here $e
    if (-not (Test-Path $p)) { continue }
    $n = [Detent.Shell]::ExtractIconEx($p, -1, $null, $null, 0)
    Check "icon $e" ($n -ge 1) "($n icon group(s))"
}

# --- 4. Updater code paths (update-selftest.exe, dry run) --------------------
$st = Join-Path $here "update-selftest.exe"
# Runs update-selftest.exe. A check passes when the exit code is the expected
# one AND (for expected failures) the output names the expected reason, so a
# check can't pass because something unrelated broke.
function SelfTest([string]$name, [bool]$expectPass, [string[]]$a, [string]$reason = "") {
    $out = (& $st @a 2>&1 | Out-String).Trim()
    $ok = ($LASTEXITCODE -eq 0)
    $why = ($reason -eq "") -or ($out -match $reason)
    Check $name (($ok -eq $expectPass) -and $why) ("(expected " + $(if ($expectPass) { "PASS" } else { "FAIL ~ /$reason/" }) + ") " + $out)
}
if (Test-Path $st) {
    # A Microsoft file with an EMBEDDED signature. Get-AuthenticodeSignature
    # may report a catalog signer instead, so the pin is built from what
    # update-selftest itself reads (the embedded signer).
    $signed = $null; $cn = ""; $issuerCn = ""
    foreach ($c in @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Windows Defender\MpCmdRun.exe",
        "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    )) {
        if (-not (Test-Path $c)) { continue }
        $o = (& $st signer $c 2>&1 | Out-String)
        $m = [regex]::Match($o, 'subject_cn: "([^"]+)".*issuer_cn: "([^"]+)"')
        if ($LASTEXITCODE -eq 0 -and $m.Success) {
            $signed = $c; $cn = $m.Groups[1].Value; $issuerCn = $m.Groups[2].Value; break
        }
    }
    if ($signed) {
        Write-Host "     reference: $signed -> CN=$cn via $issuerCn"
        SelfTest "authenticode signer readable" $true @("signer", $signed)
        SelfTest "authenticode pin matches real publisher" $true @("pin", $signed, $cn, $issuerCn.Substring(0, [Math]::Min(12, $issuerCn.Length)))
        SelfTest "authenticode pin rejects other publisher" $false @("pin", $signed, "Detent", "Microsoft") "not by the pinned publisher"
        SelfTest "authenticode pin rejects other issuer" $false @("pin", $signed, $cn, "Evil CA") "not by the pinned publisher"
    } else {
        Check "authenticode reference file" $false "(no embedded-signed Microsoft exe found)"
    }
    SelfTest "authenticode unsigned detent.exe rejected" $false @("signer", (Join-Path $here "detent.exe")) "."

    $feed = Join-Path $here "releases.win.json"
    $sig = "$feed.minisig"
    if ((Test-Path $feed) -and (Test-Path $sig)) {
        SelfTest "feed signature (dev key)" $true @("feed", $feed, $sig)
        $bad = Join-Path $env:TEMP "detent-tampered-releases.win.json"
        $t = [System.IO.File]::ReadAllText($feed) -replace '"Size":\s*(\d)', '"Size": 9$1'
        [System.IO.File]::WriteAllText($bad, $t)
        SelfTest "feed tampered rejected" $false @("feed", $bad, $sig) "signature is not valid"
        Remove-Item $bad -ErrorAction SilentlyContinue
        $pkg = Get-ChildItem $here -Filter "*-full.nupkg" | Select-Object -First 1
        if ($pkg) {
            $env:DETENT_DEV_SKIP_AUTHENTICODE = "1"
            SelfTest "package hash + contents (authenticode skipped, dev)" $true @("package", $pkg.FullName, $feed, $sig, "--current", "0.0.1")
            Remove-Item Env:\DETENT_DEV_SKIP_AUTHENTICODE
            $env:DETENT_DEV_PUBLISHER = "Microsoft Corporation|Microsoft"
            SelfTest "package with unsigned exes rejected by publisher pin" $false @("package", $pkg.FullName, $feed, $sig, "--current", "0.0.1") "publisher check failed"
            Remove-Item Env:\DETENT_DEV_PUBLISHER
            SelfTest "package with no publisher pinned accepted on the signed feed alone" $true @("package", $pkg.FullName, $feed, $sig, "--current", "0.0.1") "authenticode required: false"
            $env:DETENT_DEV_SKIP_AUTHENTICODE = "1"
            SelfTest "package not newer than current rejected" $false @("package", $pkg.FullName, $feed, $sig, "--current", "99.0.0") "no newer release"
            $badPkg = Join-Path $env:TEMP "detent-tampered-full.nupkg"
            Copy-Item $pkg.FullName $badPkg
            [System.IO.File]::AppendAllText($badPkg, "x")
            SelfTest "package changed after signing rejected" $false @("package", $badPkg, $feed, $sig, "--current", "0.0.1") "does not match the signed feed"
            Remove-Item $badPkg -ErrorAction SilentlyContinue
            Remove-Item Env:\DETENT_DEV_SKIP_AUTHENTICODE
            # Velopack layout
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [System.IO.Compression.ZipFile]::OpenRead($pkg.FullName)
            $names = $zip.Entries | ForEach-Object { $_.FullName }
            $zip.Dispose()
            foreach ($e in $exes) { Check "nupkg contains lib/app/$e" ($names -contains "lib/app/$e") "" }
            Check "nupkg contains Squirrel.exe (Update.exe)" (($names | Where-Object { $_ -match 'Squirrel\.exe$' }).Count -ge 1) ""
            foreach ($l in @("LICENSE.txt", "licenses/OFL-BricolageGrotesque.txt", "licenses/OFL-InstrumentSans.txt")) {
                Check "nupkg contains lib/app/$l" ($names -contains "lib/app/$l") ""
            }
            Check "no per-user Setup.exe / Portable.zip shipped" ((Get-ChildItem $here -Include "*-Setup.exe", "*-Portable.zip" -Recurse).Count -eq 0) ""
        } else { Check "nupkg present" $false "" }
    } else { Check "feed files present" $false "" }
    SelfTest "velopack hook recognised" $true @("hook", "--veloapp-install")
    # The elevated helper's GitHub check (no feed key), with its own HTTPS
    # (no proxy, compiled-in roots), against the real v0.2.1 release: needs
    # the network, reads only.
    SelfTest "github: v0.2.1 checks out through the helper's HTTPS" $true @("github", "0.2.1")
    # How the elevated helper opens the files the app names (apply.rs
    # open_input_file): a plain local file opens; a pipe, UNC, device, a
    # path with '..' or a stream does not. Nothing is written.
    $plain = Join-Path $here "releases.win.json"
    SelfTest "input: local file opens" $true @("input", $plain)
    SelfTest "input: named pipe refused" $false @("input", '\\.\pipe\detent-selftest-none') "non-local or unsafe"
    SelfTest "input: UNC refused" $false @("input", '\\localhost\C$\Windows\win.ini') "non-local or unsafe"
    SelfTest "input: '..' refused" $false @("input", (Join-Path $here "..\x.json")) "non-local or unsafe"
    SelfTest "input: stream refused" $false @("input", "$($plain):alt") "non-local or unsafe"
    SelfTest "input: device name refused" $false @("input", (Join-Path $here "NUL")) "."
    SelfTest "input: folder refused" $false @("input", $here) "not a regular file"

    # detent-app.exe must exit at once when the MSI runs its install hook
    # (it would otherwise open a window from msiexec). Not elevated: the hook
    # itself changes nothing.
    $app = Join-Path $here "detent-app.exe"
    if (Test-Path $app) {
        $p = Start-Process $app -ArgumentList "--veloapp-install", "0.2.1" -PassThru -WindowStyle Hidden
        $exited = $p.WaitForExit(10000)
        if (-not $exited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        Check "detent-app.exe exits on --veloapp-install" $exited "(exit code $(if ($exited) { $p.ExitCode } else { 'none, killed after 10 s' }))"
    }
} else {
    Check "update-selftest.exe present" $false ""
}

Write-Host ""
Write-Host "pkg.ps1: $script:pass passed, $script:fail failed"
exit $script:fail
