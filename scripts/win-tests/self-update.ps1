# A real self-update of an MSI-installed Detent, on a disposable, elevated
# Windows machine (GitHub's runners). It installs, breaks and removes Detent
# and creates a local user: never run it on a PC anyone uses.
#
#   scripts/win-tests/self-update-build.sh C:/detent-update-test/builds
#   pwsh scripts/win-tests/self-update.ps1 -Builds C:\detent-update-test\builds
#
# The builds have the `update-test` feature: C:\detent-update-test stands in
# for GitHub (crates/update/src/update_test.rs). Everything else is what
# ships: the MSI from vpk, the elevated helper, the package.
#
# Prints PASS/FAIL/INFO lines; the exit code is the number of failures.

param([Parameter(Mandatory = $true)][string]$Builds)
$ErrorActionPreference = 'Stop'

$test = 'C:\detent-update-test'
$root = Join-Path $env:ProgramFiles 'Detent'
$current = Join-Path $root 'current'
$data = Join-Path $env:ProgramData 'Detent'
$driver = Join-Path $current 'update-now.exe'
$uninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Detent.lnk'
$trusted = 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators', 'NT SERVICE\TrustedInstaller'
$v = @{}
foreach ($k in 'old', 'new', 'newer') { $v[$k] = (Get-Content "$Builds\$k\version.txt").Trim() }

$script:failures = 0
$script:section = ''
function Result([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "PASS [$script:section] $name" }
    else { $script:failures++; Write-Host "FAIL [$script:section] $name $detail" }
}
function Info([string]$text) { Write-Host "INFO [$script:section] $text" }

# ---- what is installed -----------------------------------------------------

function Get-Sha([string]$path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash }

# The files a package puts below the install root: relative path -> SHA-256.
$script:expected = @{}
function Get-Expected([string]$which) {
    if (-not $script:expected[$which]) {
        $dir = "$test\unpacked\$which"
        Expand-Archive (Get-Item "$Builds\$which\pkg\*-full.nupkg").FullName $dir -Force
        $files = @{}
        foreach ($f in Get-ChildItem "$dir\lib\app" -Recurse -File) {
            $rel = $f.FullName.Substring("$dir\lib\app\".Length)
            $to = switch ($rel) {
                'Squirrel.exe' { 'Update.exe' }
                'Detent_ExecutionStub.exe' { 'Detent.exe' }
                default { "current\$rel" }
            }
            $files[$to] = Get-Sha $f.FullName
        }
        $script:expected[$which] = $files
    }
    $script:expected[$which]
}

# What differs between the install folder and version `$which`; '' if nothing.
# (A program that ran while its file was put back is set aside until the next
# helper start; Test-NothingLeft checks that it goes.)
function Get-Difference([string]$which) {
    $want = Get-Expected $which
    $bad = @()
    foreach ($rel in $want.Keys) {
        $p = Join-Path $root $rel
        if (-not (Test-Path -LiteralPath $p)) { $bad += "missing $rel" }
        elseif ((Get-Sha $p) -ne $want[$rel]) { $bad += "different $rel" }
    }
    if (Test-Path $root) {
        foreach ($f in Get-ChildItem $root -Recurse -File -Force) {
            $rel = $f.FullName.Substring($root.Length + 1)
            if (-not $want.ContainsKey($rel) -and $rel -notin '.msi-installed', 'current\update-now.exe' -and
                $rel -notlike 'update-swap\aside\*') { $bad += "extra $rel" }
        }
    }
    $bad -join '; '
}

function Get-DisplayVersion {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$uninstallKey\MSI:Detent")
    if ($k) { $k.GetValue('DisplayVersion') }
}

function Get-ProductCodes {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($uninstallKey)
    foreach ($n in $k.GetSubKeyNames()) {
        if ($n -like '{*}' -and $k.OpenSubKey($n).GetValue('DisplayName') -eq 'Detent') { $n }
    }
}

function Get-DetentProcess([string]$name = 'detent*') {
    Get-Process $name -ErrorAction SilentlyContinue | Where-Object { $_.Path }
}
function Stop-Detent {
    Get-DetentProcess | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}

function Invoke-Msi([string[]]$arguments, [string]$log) {
    $p = Start-Process msiexec.exe -ArgumentList ($arguments + '/qn', '/norestart', '/l*v', "$test\logs\$log.log") -Wait -PassThru
    $p.ExitCode
}
function Get-Msi([string]$which) { (Get-Item "$Builds\$which\pkg\*.msi").FullName }

function Remove-Detent {
    Stop-Detent
    foreach ($code in Get-ProductCodes) { [void](Invoke-Msi @('/x', $code) "reset-uninstall") }
    if (Test-Path $root) { Remove-Item $root -Recurse -Force }
}

# The old version, exactly as its MSI installs it, plus the test's driver.
function Reset-Install {
    Stop-Detent
    Remove-Item "$test\pause-in-swap", "$test\paused" -ErrorAction SilentlyContinue
    if ((Get-DisplayVersion) -ne $v.old -or (Get-Difference 'old')) {
        Remove-Detent
        $code = Invoke-Msi @('/i', (Get-Msi 'old')) 'install-old'
        if ($code -ne 0) { throw "installing the old MSI: $code" }
    }
    if (-not (Test-Path $driver)) { Copy-Item "$Builds\update-now.exe" $driver }
}

# ---- a standard user -------------------------------------------------------

$userDir = "$test\user"
function New-StandardUser {
    $pw = ConvertTo-SecureString "Aa1!$([guid]::NewGuid())" -AsPlainText -Force
    $user = New-LocalUser 'detent-standard' -Password $pw -PasswordNeverExpires
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $userDir -Force | Out-Null
    icacls $userDir /grant '*S-1-1-0:(OI)(CI)M' | Out-Null
    Set-Content "$userDir\try.cmd" @"
@echo off
whoami /groups | find "S-1-5-32-544" >nul && echo IS-ADMIN
"$current\detent.exe" --version
echo START %errorlevel%
(echo x > "$current\user.txt") 2>nul && echo WROTE new file in current
(echo x > "$root\user.txt") 2>nul && echo WROTE new file in root
(echo x >> "$current\detent-app.exe") 2>nul && echo WROTE detent-app.exe
(echo x >> "$current\detent-helper.exe") 2>nul && echo WROTE detent-helper.exe
(echo x >> "$root\Update.exe") 2>nul && echo WROTE Update.exe
ren "$current\detent.exe" gone.exe 2>nul && echo WROTE renamed detent.exe
md "$current\user" 2>nul && echo WROTE new folder in current
echo DONE
"@
    New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\detent-standard", $pw)
}

# Can the standard user start version `$which`, and change nothing?
function Test-StandardUser([string]$which) {
    Remove-Item "$userDir\out.txt" -ErrorAction SilentlyContinue
    Start-Process cmd.exe -ArgumentList '/c', "$userDir\try.cmd > $userDir\out.txt" -Credential $cred -WorkingDirectory $userDir -Wait -WindowStyle Hidden
    $out = (Get-Content "$userDir\out.txt" -ErrorAction SilentlyContinue) -join ' | '
    Result "a standard user starts detent.exe $($v[$which])" ($out -match "detent $([regex]::Escape($v[$which])) \| START 0" -and $out -notmatch 'IS-ADMIN') $out
    Result 'a standard user can change nothing in the install folder' ($out -match 'DONE' -and $out -notmatch 'WROTE') $out
}

# ---- the release and the update --------------------------------------------

# Publishes version `$which` in the folder that stands in for GitHub.
function Publish-Release([string]$which) {
    $ver = $v[$which]
    $gh = "$test\github.com\ToTt0G\detent\releases\download\v$ver"
    $api = "$test\api.github.com\repos\ToTt0G\detent"
    Remove-Item "$test\github.com", "$test\api.github.com" -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $gh, "$api\releases\tags" -Force | Out-Null
    Copy-Item "$Builds\$which\pkg\*.nupkg", "$Builds\$which\pkg\releases.win.json" $gh
    $release = [ordered]@{
        tag_name = "v$ver"; draft = $false; prerelease = $true
        assets   = @(Get-ChildItem $gh -File | ForEach-Object {
                [ordered]@{
                    name = $_.Name; size = $_.Length; digest = "sha256:$((Get-Sha $_.FullName).ToLower())"
                    browser_download_url = "https://github.com/ToTt0G/detent/releases/download/v$ver/$($_.Name)"
                }
            })
    }
    $release | ConvertTo-Json -Depth 5 | Set-Content "$api\releases\tags\v$ver.json" -Encoding utf8NoBOM
    ConvertTo-Json @($release) -Depth 6 | Set-Content "$api\releases.json" -Encoding utf8NoBOM
}

# Asks for the update as the app does, and returns what the app would see.
function Start-Update([string[]]$arguments = @()) {
    Remove-Item "$env:LOCALAPPDATA\Detent\updates" -Recurse -Force -ErrorAction SilentlyContinue
    $out = & $driver @arguments
    Info "update-now: $out"
    "$out"
}

# Waits until no helper and no Update.exe is left.
function Wait-UpdateEnd([int]$seconds = 180) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        $busy = @(Get-DetentProcess 'detent-helper') + @(Get-DetentProcess 'Update')
        if (-not $busy) { return }
        Start-Sleep -Milliseconds 300
    }
    Info "still running after $seconds s: $(($busy | ForEach-Object Path) -join ', ')"
}

function Test-NothingLeft {
    $left = {
        @(Get-ChildItem "$root\update-staging", "$root\VelopackTemp" -Directory -ErrorAction SilentlyContinue) +
        @(Get-ChildItem "$data\update" -Directory -ErrorAction SilentlyContinue) +
        @(Get-Item "$root\update-swap" -ErrorAction SilentlyContinue)
    }
    $end = (Get-Date).AddSeconds(20)
    while ((& $left) -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 500 }
    Result 'nothing is left in staging' (-not (& $left)) ((& $left | ForEach-Object FullName) -join ', ')
}

function Test-OldIntact {
    $diff = Get-Difference 'old'
    Result 'the old version is intact' ($diff -eq '') $diff
    $said = if (Test-Path "$current\detent.exe") { & "$current\detent.exe" --version }
    Result 'the old version runs' ($said -eq "detent $($v.old)") "$said"
    Result 'Windows lists the old version' ((Get-DisplayVersion) -eq $v.old) (Get-DisplayVersion)
}

function Test-NewInstalled([string]$which) {
    $diff = Get-Difference $which
    Result "every file is version $($v[$which])'s, and no other" ($diff -eq '') $diff
    $app = (Get-Item "$current\detent-app.exe" -ErrorAction SilentlyContinue).VersionInfo.ProductVersion
    Result "current\detent-app.exe is $($v[$which])" ($app -eq $v[$which]) $app
    $said = if (Test-Path "$current\detent.exe") { & "$current\detent.exe" --version }
    Result "detent.exe runs and says $($v[$which])" ($said -eq "detent $($v[$which])") "$said"
    Result "Windows lists $($v[$which])" ((Get-DisplayVersion) -eq $v[$which]) (Get-DisplayVersion)
}

# Every object's permissions, by path: `Access` alone, since the MSI's
# owner is SYSTEM and an update's is Administrators (checked separately).
function Get-Permissions {
    $acl = @{}
    foreach ($f in @(Get-Item $root, $current) + @(Get-ChildItem $root -Recurse -Force)) {
        if ($f.FullName -ne $driver) { $acl[$f.FullName] = (Get-Acl -LiteralPath $f.FullName).GetSecurityDescriptorSddlForm('Access') }
    }
    $acl
}
function Test-Permissions([hashtable]$before) {
    $bad = @()
    foreach ($p in (Get-Permissions).GetEnumerator()) {
        if ($before.ContainsKey($p.Key) -and $before[$p.Key] -ne $p.Value) { $bad += "$($p.Key): $($p.Value), was $($before[$p.Key])" }
        $owner = (Get-Acl -LiteralPath $p.Key).Owner
        if ($owner -notin $trusted) { $bad += "$($p.Key) is owned by $owner" }
    }
    Result "permissions are the MSI's" (-not $bad) ($bad -join '; ')
}

# The app that a finished (or failed) update starts again.
function Test-Relaunched([datetime]$since, [string]$which) {
    $end = (Get-Date).AddSeconds(20)
    do {
        $app = Get-DetentProcess 'detent-app' | Where-Object { $_.StartTime -gt $since }
        if ($app) { break }
        Start-Sleep -Milliseconds 300
    } while ((Get-Date) -lt $end)
    Result 'the app was started again' ([bool]$app)
    if ($app) {
        $app = @($app)[0]
        Result "the started app is $($v[$which])" ($app.MainModule.FileVersionInfo.ProductVersion -eq $v[$which])
        $info = Get-CimInstance Win32_Process -Filter "ProcessId=$($app.Id)"
        # The runner has no unelevated desktop to compare with. On a PC,
        # Explorer isn't elevated, so what it starts isn't either.
        $parent = (Get-Process -Id $info.ParentProcessId -ErrorAction SilentlyContinue).ProcessName
        Result 'Explorer started it, not the elevated helper' ($parent -eq 'explorer') $parent
        $line = $info.CommandLine
        Info "started as: $line"
        $line
    }
}

function Show-Logs {
    foreach ($f in @("$data\helper.log", "$data\update-error.txt", "$root\update-staging\last-error.txt") +
        @(Get-ChildItem "$env:TEMP\velopack*.log", "$env:LOCALAPPDATA\Detent\*.log" -ErrorAction SilentlyContinue | ForEach-Object FullName)) {
        if (Test-Path $f) { Write-Host "--- $f"; Get-Content $f -Tail 40 }
    }
    Get-ChildItem $root, "$data\update" -Recurse -ErrorAction SilentlyContinue | Format-Table FullName, Length -AutoSize | Out-String -Width 200 | Write-Host
}

function Section([string]$name, [scriptblock]$body) {
    $script:section = $name
    Write-Host "::group::$name"
    $before = $script:failures
    try { & $body } catch { Result 'ran to the end' $false "$_ $($_.ScriptStackTrace)" }
    if ($script:failures -gt $before) { Show-Logs }
    Write-Host '::endgroup::'
}

# Starts an update and stops it dead right after `$file` was replaced.
function Stop-MidSwap([string]$file) {
    Set-Content "$test\pause-in-swap" $file -NoNewline
    $out = Start-Update
    $end = (Get-Date).AddSeconds(60)
    while (-not (Test-Path "$test\paused") -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 100 }
    $paused = Test-Path "$test\paused"
    Result "the update reached the middle of the swap ($file replaced)" $paused $out
    if (-not $paused) { return $false }
    $mixed = (Get-Sha (Join-Path $root $file)) -eq (Get-Expected 'new')[$file.Replace('/', '\')]
    Result 'the folder is mixed at this point' ($mixed -and (Get-Difference 'old'))
    $lock = $null
    $held = [Threading.Mutex]::TryOpenExisting('Global\Detent-Helper-Batch', [ref]$lock)
    if ($lock) { $lock.Dispose() }
    Result 'no driver install can start meanwhile' $held
    Get-DetentProcess 'detent-helper' | Stop-Process -Force
    Start-Sleep -Seconds 1
    Remove-Item "$test\pause-in-swap", "$test\paused"
    $true
}

# ---- the test --------------------------------------------------------------

New-Item -ItemType Directory "$test\logs" -Force | Out-Null

Section 'machine' {
    Info "$([Environment]::OSVersion.VersionString), user $(whoami), session $((Get-Process -Id $PID).SessionId)"
    Info "integrity: $((whoami /groups) -match 'Mandatory Label')"
    Info "Explorer: $((Get-Process explorer -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) in session $($_.SessionId)" }) -join ', ')"
    if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) {
        # The app is started again through the desktop's Explorer.
        Start-Process explorer.exe
        Start-Sleep -Seconds 5
        Info "Explorer now: $((Get-Process explorer -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) in session $($_.SessionId)" }) -join ', ')"
    }
    $script:cred = New-StandardUser
    Publish-Release 'new'
}

Section 'installed by the MSI' {
    Reset-Install
    Test-OldIntact
    Test-StandardUser 'old'
    $script:msiPermissions = Get-Permissions
    Info "current: $($script:msiPermissions[$current])"
    Info "a file: $($script:msiPermissions["$current\detent-app.exe"])"
}

Section 'corrupted package' {
    Reset-Install
    $out = Start-Update '--corrupt'
    Result 'the helper refuses it' ($out -like 'REFUSED apply:*') $out
    Wait-UpdateEnd
    Test-OldIntact
    Test-NothingLeft
}

Section 'a driver install is running' {
    Reset-Install
    $mutex = [Threading.Mutex]::new($false, 'Global\Detent-Helper-Batch')
    try {
        $out = Start-Update
        Result 'the helper refuses' ($out -like 'REFUSED apply:*') $out
        Wait-UpdateEnd
    } finally { $mutex.Dispose() }
    Test-OldIntact
    Test-NothingLeft
}

Section 'a file nobody may touch' {
    Reset-Install
    $lock = [IO.File]::Open("$current\detent.exe", 'Open', 'Read', 'None')
    try {
        $out = Start-Update
        Wait-UpdateEnd
    } finally { $lock.Dispose() }
    Info "answer: $out"
    Test-OldIntact
    Test-StandardUser 'old'
    Test-NothingLeft
}

Section 'a file that cannot be replaced' {
    # Readable, so nothing is wrong until the swap: the app has quit by then.
    Reset-Install
    $since = Get-Date
    $lock = [IO.File]::Open("$current\detent-app.exe", 'Open', 'Read', 'Read')
    try {
        $out = Start-Update
        Result 'the helper takes over' ($out -like 'OK*') $out
        Wait-UpdateEnd
    } finally { $lock.Dispose() }
    Test-OldIntact
    $line = Test-Relaunched $since 'old'
    Result 'it is told that the update failed' ("$line" -match '--update-failed') "$line"
    Stop-Detent
    Test-NothingLeft
}

Section 'killed in the middle, then any helper start' {
    Reset-Install
    if (Stop-MidSwap 'current/detent-helper.exe') {
        # detent.exe is already the new one; the app, replaced last, isn't.
        Test-StandardUser 'new'
        $app = (Get-Item "$current\detent-app.exe").VersionInfo.ProductVersion
        Result 'the app is still the old one' ($app -eq $v.old) $app
        Start-Process "$current\detent-helper.exe"
        $end = (Get-Date).AddSeconds(30)
        while ((Get-Difference 'old') -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 300 }
        Test-OldIntact
        Start-Sleep -Seconds 1
        $serving = Get-DetentProcess 'detent-helper' | Where-Object { $_.MainModule.FileVersionInfo.ProductVersion -eq $v.old }
        Result 'the old helper is the one serving' ([bool]$serving)
        Stop-Detent
        # The next start clears what the first could not: its own old file.
        Start-Process "$current\detent-helper.exe"
        Test-NothingLeft
    }
}

Section 'killed after the last file, then any helper start' {
    Reset-Install
    if (Stop-MidSwap 'current/detent-app.exe') {
        Start-Process "$current\detent-helper.exe"
        Test-NothingLeft
        Test-NewInstalled 'new'
        Test-Permissions $script:msiPermissions
        Remove-Detent
    }
}

Section 'the update' {
    Reset-Install
    $since = Get-Date
    # A window left open somewhere (another session, say): it doesn't quit.
    $open = Start-Process "$current\detent-app.exe" -PassThru
    Start-Sleep -Seconds 3
    Info "an old app is running: $(-not $open.HasExited)"
    $since = Get-Date
    $out = Start-Update
    Result 'the helper takes over' ($out -like 'OK*') $out
    Wait-UpdateEnd
    Info "took $([int]((Get-Date) - $since).TotalSeconds) s"
    Test-NewInstalled 'new'
    Result 'the test driver, not part of the package, is gone' (-not (Test-Path $driver))
    Test-Permissions $script:msiPermissions
    Test-StandardUser 'new'
    $line = Test-Relaunched $since 'new'
    Result 'it is not told of a failure' ($line -and "$line" -notmatch '--update-failed') "$line"
    Result 'the old app is gone' $open.HasExited
    Test-NothingLeft
    Result 'the start menu shortcut is there' (Test-Path $shortcut)
    Stop-Detent
}

Section 'a newer MSI over the updated copy' {
    if ((Get-Difference 'new')) { throw 'the update before this did not work' }
    Result 'msiexec succeeds' ((Invoke-Msi @('/i', (Get-Msi 'newer')) 'install-newer') -eq 0)
    Test-NewInstalled 'newer'
    Result 'one Detent is registered' (@(Get-ProductCodes).Count -eq 1) (Get-ProductCodes)
    Test-StandardUser 'newer'
}

function Test-Uninstall {
    Stop-Detent
    foreach ($code in Get-ProductCodes) { Result 'msiexec /x succeeds' ((Invoke-Msi @('/x', $code) 'uninstall') -eq 0) }
    # (Get-ChildItem -Recurse on a missing folder searches the one above it.)
    $left = if (Test-Path $root) { (Get-ChildItem $root -Recurse | ForEach-Object FullName) -join ', ' }
    Result 'the install folder is gone' (-not (Test-Path $root)) $left
    Result 'Windows lists no Detent' (-not (Get-DisplayVersion) -and -not (Get-ProductCodes))
    Result 'the start menu shortcut is gone' (-not (Test-Path $shortcut))
    Test-NothingLeft
}

Section 'uninstall' {
    if (-not (Get-ProductCodes)) { throw 'nothing is installed' }
    Test-Uninstall
}

Section 'killed in the middle, then the update again' {
    Reset-Install
    if (Stop-MidSwap 'current/detent-helper.exe') {
        $out = Start-Update
        Result 'the helper takes over' ($out -like 'OK*') $out
        Wait-UpdateEnd
        Test-NewInstalled 'new'
        Test-Permissions $script:msiPermissions
        Test-NothingLeft
        Stop-Detent
    }
}

Section "the same version's MSI over the updated copy, then uninstall" {
    if ((Get-Difference 'new')) { throw 'the update before this did not work' }
    Result 'msiexec succeeds' ((Invoke-Msi @('/i', (Get-Msi 'new')) 'install-same') -eq 0)
    Test-NewInstalled 'new'
    Test-Uninstall
}

Write-Host "DONE failures=$script:failures"
exit $script:failures
