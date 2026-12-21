# Contributing to Detent

Thanks for helping. A few ground rules keep a driver tool safe.

## Developer Certificate of Origin

Detent uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/)
instead of a CLA. By signing off a commit you certify that you wrote it, or
otherwise have the right to submit it under the project's licence
(GPL-3.0-or-later). Sign off every commit:

```sh
git commit -s -m "Explain the change"
```

which adds `Signed-off-by: Your Name <you@example.com>`. Pull requests with
unsigned commits cannot be merged.

## Before you open a pull request

- `cargo fmt --all`
- `cargo clippy --workspace --exclude detent-app --all-targets -- -D warnings`
- `cargo test --workspace --exclude detent-app`
- For Windows-facing changes, build with `scripts/build-windows.sh` and test on
  real hardware. VMs have no real devices to update; say what you tested on.

## Rules that are not up for debate

- **No automatic or scheduled installs**, no telemetry, no upsells.
- **Policy lives in `detent-core` and is enforced in the helper.** The UI may
  show a policy decision early, but never makes one the helper doesn't repeat.
- **The helper's request list stays short.** New requests need a threat-model
  update in the same PR.
- **`unsafe` only in `detent-wu`, `detent-helper` and `detent-app`**, and every
  block needs a `// SAFETY:` comment explaining why it is sound.
- **Third-party text is untrusted.** Device names and driver titles are never
  parsed as instructions, and CLI/MCP output marks them as untrusted.
- New dependencies must pass `cargo deny check` (GPL-3.0-compatible licences only).

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please don't file them as public issues.
