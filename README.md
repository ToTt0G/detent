# Detent

A free, open-source driver updater for Windows 10 22H2+ and Windows 11 (x64).
Scan, one click, done, with Undo. Licensed GPL-3.0-or-later.

> **Status: early development.** Nothing here installs drivers yet. The core
> logic, the helper protocol and the Windows build work; the Windows Update
> source, the elevated helper and the real UI are being built.

## What Detent never does

- **Never installs or changes a driver without your click.** No automatic or
  scheduled installs, ever.
- **No telemetry.** Nothing is sent anywhere. A failure screen may offer an
  opt-in "send report" button; it is off unless you press it.
- **No upsells, no ads, no "pro" version, no scare counts.**
- **Never flashes firmware as part of "Update all".** Firmware is shown
  separately and needs its own explicit choice.
- **Never offers an older driver** than the one you have, and never one that
  Windows' own ranking would not prefer.
- **Never changes your global Windows Update driver settings.**

## How it works (short)

- Drivers come from **Windows Update** by default (respecting WSUS/Intune).
  Driver packs you already have on disk can fill in missing devices.
- A small elevated **helper** does the installs. It accepts only a short list
  of requests by id, re-checks policy itself, and shows its own confirmation
  window listing the exact drivers. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- Every change is journaled with the driver bound before and after, so Undo can
  roll it back. A restore point is made per batch when Windows allows it, and
  the app says honestly when it did not.

## Binaries

| File | What |
|---|---|
| `detent-app.exe` | the desktop app |
| `detent.exe` | command line: `scan`, `updates`, `install`, `undo`, `history`, `mcp` |
| `detent-helper.exe` | the elevated helper (started by the app through UAC) |

## Build

Linux cross-build to Windows (the main dev setup):

```sh
cargo install --locked cargo-xwin   # plus clang, lld, llvm, wine64, msitools
scripts/build-windows.sh            # -> dist/windows/*.exe
cargo test -p detent-core -p detent-ipc
```

Native Windows: `cargo build --release -p detent-app -p detent-cli -p detent-helper`
with the Visual Studio Build Tools and Windows SDK installed.

Details: [docs/BUILDING.md](docs/BUILDING.md). Architecture: [docs/PLAN.md](docs/PLAN.md).
Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Security: [SECURITY.md](SECURITY.md).

## Licence

GPL-3.0-or-later; see [LICENSE](LICENSE). Drivers themselves belong to their
vendors and are not covered by this licence.
