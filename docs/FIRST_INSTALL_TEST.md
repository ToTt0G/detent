# First real install: one SteelSeries extension driver

This is the first time Detent changes a real PC. It installs **one** driver,
the SteelSeries extension driver that Windows Update offers this PC, through
the elevated helper. Then it checks Detent's journal and undoes the install.
It uses the extension driver because it is small and adds to the device's
driver without replacing it. Removing it puts the device back as it was.

Plan on 10 minutes. Nothing changes until you type `YES` and click **Install**
in Detent's own window. Cancel at any prompt and nothing is installed.

## Before you start

- Close SteelSeries GG/Sonar if you can (the extension may restart its
  service), and save your work. A reboot is unlikely but possible.
- System Protection must be on for drive C: (Start → "Create a restore point"
  → the C: drive says "On"). The script stops if it cannot make a restore
  point.

## 1. Get the files (normal PowerShell, not as administrator)

```powershell
mkdir C:\detent-test\first-install -Force
scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/first-install/* C:\detent-test\first-install\
cd C:\detent-test\first-install
```

You get `detent.exe`, `detent-helper.exe`, `first-real-install.ps1` and
`SHA256SUMS`. Keep `detent.exe` and `detent-helper.exe` in the same folder:
the helper only accepts a `detent.exe` from its own folder.

## 2. Install

```powershell
powershell -ExecutionPolicy Bypass -File .\first-real-install.ps1
```

What happens:

1. It checks the files against `SHA256SUMS` and saves the current drivers
   (`detent --json scan`, `pnputil /enum-drivers /class Extension`).
2. It asks Detent for updates and stops unless exactly **one** SteelSeries
   driver from Windows Update is offered. It prints that driver.
3. **UAC prompt 1 (PowerShell):** makes a restore point called "Before Detent
   first install". Windows makes at most one every 24 hours; if one already
   exists from today, the script uses that one.
4. You type `YES`. **UAC prompt 2 ("Detent helper"):** then Detent's window
   lists exactly this one driver. Check the device, provider and version,
   then click **Install**.
5. It reads the drivers and the journal again and prints the before/after:
   the journal row should show the extension driver as *after* (a new
   `oemNN.inf`, provider SteelSeries) and an extension package added to the
   driver store.

Exit codes from `detent install`: 0 installed, 3 failed, 4 you declined or
cancelled. Then check the SteelSeries device still works.

## 3. Undo

```powershell
powershell -ExecutionPolicy Bypass -File .\first-real-install.ps1 -Undo
```

It shows the journal entry it will undo and asks for `YES`. UAC prompts for
the helper again, and Detent's window asks you to confirm the rollback. For
an extension driver, undo removes the package Detent added
(`DiUninstallDriver`) and lets Windows rescan the device. The script then
shows the extension package removed from the driver store.

## If something goes wrong

- Everything the script saw is in `.\out\`: the transcript, the JSON from
  each step, the extension list before and after, and a copy of
  `%ProgramData%\Detent\helper.log`. Send that folder back.
- **"…is not running as administrator, so it is not Detent's helper":**
  Detent checks that the helper's pipe belongs to an elevated process before
  it talks to it. This check has not yet run against a real elevated helper.
  If it refuses, nothing was installed. Send `.\out\`.
- **Device misbehaves after the install:** run the undo first. If that fails,
  use System Restore (Start → "Create a restore point" → System Restore → the
  "Before Detent first install" point).
- To remove the extension by hand (elevated):
  `pnputil /delete-driver oemNN.inf /uninstall`, with the `oemNN.inf` the
  journal shows as *after*.
