# Building Detent

We develop on Linux (`basement-server`) and test on a real Windows 11 PC that
has no Visual Studio. So the normal path is: **cross-compile on Linux to
`x86_64-pc-windows-msvc` with cargo-xwin, copy the .exe files to the PC**.

## TL;DR

```sh
scripts/build-windows.sh          # release: dist/windows/{detent-app,detent,detent-helper}.exe
cargo test -p detent-core -p detent-ipc
```

On the Windows PC:

```powershell
scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/* .
.\detent.exe updates          # this PC: every source in the settings file
.\detent-app.exe              # this PC (add --fake for made-up data)
```

Both read and the app writes `%LOCALAPPDATA%\Detent\settings.json` (sources,
driver pack folders, ignored devices). `DETENT_SETTINGS=<file>` points both at
another file, e.g. a throwaway one for tests.

## One-time setup (Linux)

The Rust toolchain is pinned in `rust-toolchain.toml` (stable **1.100.0**,
with the `x86_64-pc-windows-msvc` target); rustup installs it automatically.

| Tool | Why | Install (Ubuntu 24.04) |
|---|---|---|
| cargo-xwin 0.25 | Downloads the MSVC CRT + Windows SDK libs and drives clang-cl/lld-link | `cargo install --locked cargo-xwin` |
| clang, lld, llvm | C compiler, `lld-link`, `llvm-lib`, `llvm-rc` (resources/icons) | `sudo apt install clang lld llvm` |
| wine64 | Runs Microsoft's `fxc.exe` to compile GPUI's shaders (release builds only) | `sudo apt install --no-install-recommends wine64` |
| msitools | Extracts `fxc.exe` from the Windows SDK installer | `sudo apt install msitools` |

No sudo? Put an LLVM release tarball under `~/.local/llvm` and add its `bin`
to `PATH`; Wine is only needed for release builds of the app (see below).

### Licences

`scripts/build-windows.sh` sets `XWIN_ACCEPT_LICENSE=1`, which accepts the
Microsoft CRT / Windows SDK licence for the files cargo-xwin downloads
(<https://go.microsoft.com/fwlink/?LinkId=2086102>). `scripts/fetch-fxc.py`
uses the same licence for `fxc.exe` and refuses to run without that variable.

### Caches (all under `~/.cache`)

| Path | Contents | Size |
|---|---|---|
| `~/.cache/cargo-xwin` | CRT + SDK headers/libs (`XWIN_CACHE_DIR`) | ~1.2 GB |
| `~/.cache/detent/fxc` | `fxc.exe`, `d3dcompiler_47.dll` | 5 MB |
| `~/.cache/detent/wine` | Wine prefix used only for fxc | ~700 MB |
| `~/.cache/detent/gpui-shaders/<hash>` | Compiled `.cso` shaders, keyed by `shaders.hlsl` hash | 50 KB |

Build output goes to the repo's `target/` (or `$CARGO_TARGET_DIR`).

## GPUI and its shaders (the one tricky part)

GPUI 0.3's Windows renderer (`gpui_renderer_d3d11`) embeds HLSL shaders
compiled by **`fxc.exe`**, which only exists on Windows. Its build script:

- on a **Windows host** finds `fxc.exe` in the Windows SDK (CI does this);
- on a **non-Windows host**, release builds **panic** unless `GPUI_SHADERS_DIR`
  points at precompiled `.cso` files; debug builds get **empty placeholder
  shaders**, so a debug `detent-app.exe` compiles but **cannot render**.

Our fix, fully automatic in `scripts/build-windows.sh`:

1. `scripts/fetch-fxc.py` reads Visual Studio's release manifest (the same
   source cargo-xwin uses), downloads the Windows SDK package *"Windows SDK for
   Windows Store Apps Tools"* (sha256-checked), and extracts the genuine x64
   `fxc.exe` and `d3dcompiler_47.dll`.
2. `scripts/gpui-shaders.sh` runs that `fxc.exe` under Wine with exactly GPUI's
   flags (`/T {vs,ps}_4_1 /E <module>_{vertex,fragment} /O3`) for all 16
   shaders and caches the output by the hash of GPUI's `shaders.hlsl`. Since
   it is Microsoft's own compiler and DLL, the output matches a native build.
3. The script exports `GPUI_SHADERS_DIR` for the cargo build.

When GPUI is updated, the hash changes and the shaders are rebuilt
automatically. To use shaders from elsewhere (e.g. a CI artifact), set
`GPUI_SHADERS_DIR` yourself before running the script.

### Why not gpui-component / gpui-kit?

`gpui-component` 1.0.0 (gpui-kit) targets gpui 0.3.0 and **does cross-build**
(probe: 18 MB .exe vs 10.8 MB without it). We don't use it yet: our UI is
mostly custom-drawn (the dial, the list rows), and it pulls in about 130 more
crates (editor, LSP types, markdown, file watching). It can be added later for
a specific widget if that saves real work.

## Commands

```sh
# Linux-side checks (what CI's Linux job runs)
cargo fmt --all --check
cargo clippy --workspace --exclude detent-app --all-targets -- -D warnings
cargo test --workspace --exclude detent-app

# Windows binaries
scripts/build-windows.sh                 # release, all three
PROFILE=dev scripts/build-windows.sh     # debug (fast; app can't render, CLI fine)
cargo xtask build-windows                # same as the script
cargo xtask zip                          # + dist/detent-<ver>-windows-x64.zip
cargo xtask dist                         # Velopack nupkg + feed (MSI on Windows); docs/RELEASING.md
cargo xtask icons                        # checks assets/icon/detent.ico

# A single crate for Windows
XWIN_ACCEPT_LICENSE=1 cargo xwin check --target x86_64-pc-windows-msvc -p detent-wu

# Fake data from the CLI (Linux or Windows; off Windows --fake is required)
cargo run -p detent-cli -- updates --fake
cargo run -p detent-cli -- updates --fake=300 --json

# The app with fake data (Linux needs X11; Xvfb works for screenshots)
cargo run -p detent-app -- --fake
cargo run -p detent-app -- --state results --theme=light --size 960x640
```

`detent-app` is excluded from Linux clippy/test because GPUI on Linux needs
X11/Wayland development libraries; it is checked by the Windows build.

The app and the CLI default to **this PC** on Windows (real devices, every
driver source, the elevated helper for installs) and to fakes elsewhere.
`--fake[=prototype|30|300|N]` picks fake data on Windows too; nothing on the
PC changes then. App `--state` stills use fakes unless `--real` is given.

## Notes on the binaries

- **`detent-app.exe`, not `Detent.exe`**: Windows file names are
  case-insensitive, so `Detent.exe` and `detent.exe` would be the same file.
- The C runtime is linked statically (`+crt-static` in `.cargo/config.toml`),
  so the PC needs no Visual C++ Redistributable. `api-ms-win-crt-*` (UCRT) is
  part of Windows 10+.
- The Detent icon is embedded into `detent-app.exe` and `detent.exe` via
  `build.rs` + `embed-resource` (uses `llvm-rc` when cross-compiling).
- GPUI embeds its own manifest (PerMonitorV2 DPI awareness, common controls v6).

## Parallel work: avoid the build lock

Several engineers share this checkout. Cargo takes a lock on the target
directory, so give each person (or agent) their own:

```sh
export CARGO_TARGET_DIR=/srv/t3/repos/detent/target-$USER-wu   # e.g. target-wu, target-app
```

`target-*/` is gitignored. `scripts/build-windows.sh` honours
`CARGO_TARGET_DIR`. Shared caches (`~/.cargo/registry`, `~/.cache/cargo-xwin`,
the shader cache) are safe to share. Remove your target dir when done; a full
Windows release build of the app is ~3-4 GB.

## Native Windows build (CI, or a dev PC with Build Tools)

Install Visual Studio 2022 Build Tools with "Desktop development with C++"
and a Windows 11 SDK (provides `fxc.exe`), then:

```powershell
cargo build --release -p detent-app -p detent-cli -p detent-helper
```
