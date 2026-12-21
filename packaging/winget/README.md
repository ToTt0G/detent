# winget manifest template

Templates for submitting Detent to
[winget-pkgs](https://github.com/microsoft/winget-pkgs) (manifest schema
1.10, multi-file). Fill them in per release; see docs/RELEASING.md, step 7.

| Placeholder | Value |
|---|---|
| `{{VERSION}}` | `0.1.0` (no `v`) |
| `{{MSI_URL}}` | `https://github.com/detent-app/detent/releases/download/v{{VERSION}}/<the .msi asset>` |
| `{{MSI_SHA256}}` | upper-case SHA-256 of that MSI (`SHA256SUMS` in the release) |
| `{{PRODUCT_CODE}}` | the MSI's ProductCode, `{GUID}` (changes every version) |
| `{{RELEASE_DATE}}` | `YYYY-MM-DD` |

Read the ProductCode on Windows:

```powershell
$i = New-Object -ComObject WindowsInstaller.Installer
$db = $i.GetType().InvokeMember("OpenDatabase","InvokeMethod",$null,$i,@((Resolve-Path .\Detent.msi).Path,0))
$v = $db.GetType().InvokeMember("OpenView","InvokeMethod",$null,$db,@("SELECT Value FROM Property WHERE Property='ProductCode'"))
$v.GetType().InvokeMember("Execute","InvokeMethod",$null,$v,$null)
$r = $v.GetType().InvokeMember("Fetch","InvokeMethod",$null,$v,$null)
$r.GetType().InvokeMember("StringData","GetProperty",$null,$r,1)
```

Validate before opening the PR: `winget validate --manifest <dir>`, then
`winget install --manifest <dir>` in Windows Sandbox.

Notes:
- Only the **per-machine MSI** is ever listed (`Scope: machine`). Velopack's
  per-user Setup.exe is not built for Detent (REVIEW C3).
- `UpgradeBehavior: install`: the MSI upgrades in place; Detent's own updater
  also keeps it current, so winget and the app may both offer an update.
- The publisher identity must match the Authenticode signer once releases
  are signed.
