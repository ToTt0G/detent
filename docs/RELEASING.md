# Releasing Detent

How a Detent release is built, signed and published, and how its trust
anchors are kept: today **the GitHub account that publishes releases**;
optionally later a **feed key** and a **code-signing identity**. Read
[THREAT_MODEL.md](THREAT_MODEL.md) T5 and [REVIEW.md](REVIEW.md) C5/I1
first: whoever controls an anchor can ship code to every user, into an app
with an elevation path.

## What protects an update

The app (`detent-update`) finds the newest release in GitHub's public
release list (pre-releases count, drafts don't) and reads **that release's**
`releases.win.json`. It applies an update only when **all** of these hold,
and the elevated helper checks them **again** itself, on its own admin-only
copy of the package. The rule is in one place,
`crates/update/src/policy.rs`.

1. **Which release is genuine.** Depends on the build:
   - **No feed key compiled in** (`crates/update/keys/release.pub` has only
     comments, as today): "GitHub trust". The release must be a published
     (not draft) release of `ToTt0G/detent`, read from GitHub's API over
     HTTPS, and the package's size and SHA-256 must match both
     `releases.win.json` and the `digest` GitHub's API reports for the
     uploaded file. A file with no digest is refused. The helper takes only
     a version and the package path from the app and asks GitHub itself.
   - **A feed key compiled in:** `releases.win.json` must carry a valid
     **minisign** signature from it, with the signed trusted comment
     `detent-feed v1 channel=win timestamp=<unix>`, and the timestamp must
     not be older than the newest feed already seen. The package's size and
     SHA-256 must match that signed feed.
2. The version is strictly newer than the installed one.
3. **Once a publisher is pinned** (`crates/update/src/trust.rs`), **every**
   executable in the package (ours, Velopack's `Squirrel.exe` and the
   execution stub) has a valid Authenticode signature from it.

Today there is neither a feed key nor a pinned publisher: **whoever controls
the GitHub account (or a token that can publish releases) can ship code that
the helper runs as administrator** (THREAT_MODEL T5). Keep two-factor
sign-in on that account. Adding the feed key (the ceremony below) makes the
signature required again; pinning a publisher makes 3 mandatory; nothing
else changes in either case.

A copy that can't update itself (not installed in Program Files: a portable
or development run) or a release without a package for it offers
`Get <version>`, which opens the release page. Debug builds also trust the
dev key (so they use the feed-key rule) and honour
`DETENT_DEV_SKIP_AUTHENTICODE=1`.

The updater only touches Detent itself: with "Auto-update app" on it checks
at most once a day (`Updater::due`); "Check for updates" in Settings checks
at once. It sends no ids, no token and no telemetry, talks only to pinned
GitHub hosts, and never applies anything without the user's click.

## Before the first release (once)

### 1. Signing eligibility checklist

Pick one provider and record the decision here.

| Option | Who can use it | Cost | Notes |
|---|---|---|---|
| **Azure Artifact Signing** (formerly Trusted Signing) | Public Trust: organisations in the US, Canada, EU, UK; **individuals in the US and Canada only** (Microsoft's list; some 2026 reports say individual onboarding is paused) | ~$10/month | OIDC from GitHub Actions, no stored secret. Certificates rotate every few days: pin the **identity** (subject CN + issuer prefix `Microsoft ID Verified CS`), never a thumbprint. |
| **SignPath Foundation** | Open-source projects, **any country**, individuals included: the right path for a maintainer outside the US/Canada | Free | Certificate is issued to *SignPath Foundation* (subject CN), so the pin is that identity. Requirements (check the current terms): OSI licence (GPL-3.0 is fine), public repo, builds from CI on GitHub-hosted runners, no proprietary code, the project page states the signing policy, a code-signing policy and a named team with MFA. Apply at signpath.org; approval takes weeks. |
| OV certificate (Certum Open Source, Sectigo, …) | Anyone with ID | €30–300/year | Hardware token or cloud HSM; long-lived, so a thumbprint pin is possible (`RELEASE_THUMBPRINTS_SHA256`). |
| Microsoft Store | Anyone | One-time fee | Store signs; separate distribution channel, not covered here. |

Checklist:

- [ ] Eligibility confirmed in writing (screenshot/email in the maintainers' notes).
- [ ] Identity validated; the exact certificate subject known (subject CN, O, issuing CA CN).
- [ ] `RELEASE_PUBLISHERS` in `crates/update/src/trust.rs` filled in, in a **reviewed commit** of its own.
- [ ] Repository variables set (below) and a test tag released to a draft.
- [ ] `update-selftest signer` on the signed exe prints the expected identity (scripts/win-tests/pkg.ps1).

### 2. Feed-key ceremony (optional)

Not needed today: without a feed key, releases are trusted as GitHub
publishes them (above). The key is what to add once more people use Detent:
then a stolen GitHub account alone can no longer ship an update. Once listed
in `release.pub`, it alone decides (until a publisher is pinned) what runs
as administrator on every user's PC, and every release needs step 5 below.
It stays offline and is **never on GitHub** (no secret, no file, no CI) in
the default setup. Nobody else creates it.

The two commands (both prompt for the password):

```sh
cargo xtask keygen --out <usb>/detent-feed-key        # once
cargo xtask sign-feed releases.win.json \
    --key <usb>/detent-feed-key/detent-feed.key       # each release
```

1. On an offline (or freshly booted, network-off) machine with this repo and
   the Rust toolchain: `cargo xtask keygen --out <usb>/detent-feed-key`.
   Type a long password twice (a passphrase from a password manager). It
   writes `detent-feed.key` (encrypted, 0600) and `detent-feed.pub`.
2. Back up `detent-feed.key` (encrypted) to two separate offline media; store
   the password separately from them.
3. Append `detent-feed.pub` to `crates/update/keys/release.pub`
   (`cat <usb>/detent-feed-key/detent-feed.pub >> crates/update/keys/release.pub`)
   and commit it on its own ("update: release feed key <key id>"), reviewed
   by a second maintainer if there is one. Builds from then on update
   themselves; older builds keep offering `Get <version>`.
4. Write the key id (from the `.pub` file's comment) in the maintainers' notes.

**Rotation:** generate a new key the same way, list **both** public keys in
`release.pub` for at least one release (so every installed version learns the
new key through an update signed by the old one), then remove the old one.
**Compromise:** publish an update signed with the old key that ships only the
new key, revoke the release, and say so in the release notes and SECURITY.md.

**CI signing (optional, weaker):** setting the repository variable
`FEED_SIGNING=ci` makes the release workflow sign the feed with the
`DETENT_FEED_SECRET_KEY` / `DETENT_FEED_KEY_PASSWORD` secrets of the
protected `release` environment. Anyone who can change the workflow and pass
the environment's review can then sign. Use a separate key for this, not the
offline one.

### 3. GitHub settings

- Environment `release`: required reviewers, deployment branches/tags limited
  to `v*.*.*`, secrets only there.
- Tag protection rule for `v*`.
- Repository variables:

| Variable | Value |
|---|---|
| `SIGNING_PROVIDER` | empty (unsigned), `azure` or `signpath` |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | Entra app with a federated credential for `repo:<owner>/detent:environment:release` |
| `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, `AZURE_CERT_PROFILE` | Artifact Signing account |
| `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_POLICY_SLUG`, `SIGNPATH_ARTIFACT_CONFIG_SLUG`, `SIGNPATH_CONNECTOR_URL` | SignPath project; paste `packaging/signpath/artifact-configuration.xml` into its artifact configuration |
| `FEED_SIGNING` | empty (offline, default) or `ci` |

Secrets (environment `release` only): `SIGNPATH_API_TOKEN` (SignPath CI
user), and with `FEED_SIGNING=ci` the two feed-key secrets.

## Each release

1. **Version:** bump `version` in the root `Cargo.toml`, run
   `cargo check --workspace` so `Cargo.lock` follows, commit
   ("release: 0.2.0"). Release notes go in `docs/releases/v0.2.0.md`
   (optional; becomes the Velopack release notes).
2. **Pre-flight on the Windows PC:** `cargo xtask dist` on Linux, sign the
   feed with the dev key, run `scripts/win-tests/pkg.ps1` (below). All PASS.
3. **Tag** a commit that is on `main`: push it there first, so CI runs on
   it, then `git tag -s v0.2.0 && git push origin v0.2.0` (right away or
   once CI is green). The `Release` workflow runs: CI gate and
   tag/version check → Windows build (and the SBOM beside it) → signing
   (if enabled) → Velopack pack (per-machine MSI + full nupkg + feed) →
   provenance attestations → a **draft** GitHub release. About 17 minutes
   plus the approval in step 4 when CI has already passed; the gate waits
   up to 45 minutes for a CI run still going.
   - **The gate fails** when no CI run exists for a push of that exact
     commit to `main` (tag a commit that was pushed to `main`), or when it
     failed or was cancelled: fix it, or re-run it
     (`gh run rerun <id>`), then re-run the release workflow.
4. **Approve** the `release` environment when asked.
5. **Check the draft.** Download `releases.win.json` from it and check it
   lists the version and hashes you expect
   (`gh attestation verify releases.win.json --repo <owner>/detent`). No
   signing step is needed while no feed key is compiled in. **Only once a
   feed key exists:** `cargo xtask sign-feed releases.win.json --key <usb>/detent-feed-key/detent-feed.key`
   (it prints `key: RELEASE key` when the key is the one in `release.pub`)
   and upload `releases.win.json.minisig` to the draft.
6. **Publish** the draft (marking it pre-release is fine; GitHub keeps each
   file's digest when a draft is published). Installed apps see it in
   GitHub's release list within a day, or at once with "Check for
   updates", and offer "Update to <version>". With a feed key, a release
   published **without** the `.minisig` is never installed: those apps show
   "Couldn't check" on a click and stay quiet otherwise.
7. **winget:** fill in `packaging/winget/` and open a PR to
   microsoft/winget-pkgs (see its README).
8. **AV submissions** (below), the same day.

Never re-upload changed files to a published release: make a new version.

## What the release takes from CI

The release workflow does not run fmt, clippy, the tests, `cargo deny` or
`xtask icons --check` again. Its first job, `ci-gate` (token: `actions:
read` only), requires a **successful** run of `ci.yml` for a **push to
`main`** of **exactly the tagged commit**, waits for one still in progress
(45 minutes at most), and fails if there is none, or it failed or was
cancelled. CI on `main` never cancels its runs for that reason. Whatever
only the release used to check (clippy of the whole workspace and the app's
tests on Windows, the icons) now runs in CI.

The trade-off: that CI run uses a shared build cache (`Swatinem/rust-cache`),
so a poisoned cache could make CI pass when it should not. The cache affects
**the checks only**: the binaries that ship are built by the release job
from a clean checkout **without any cache**, and the gate only decides
whether that build may start. See THREAT_MODEL T5.

## Test builds (CI)

Every push to `main` (not pull requests, not forks) also packs CI's release
binaries into the per-machine MSI with `cargo xtask dist --version
<last>-ci.<run>`, where `<last>` is the newest release tag: `0.2.1-ci.31`
while `v0.2.1` is the newest. To get one: GitHub → **Actions** → **CI** →
the run for the commit → **Artifacts** at the bottom of its summary →
`detent-<version>-test-build-msi` (a zip with
`Detent-<version>-TEST-BUILD.msi`). Kept 7 days.

- **For testing only.** It is built from CI's cached build, unsigned, and
  is never a release: CI cannot write to the repository. Don't hand it out.
- **Why the last release's number:** vpk's MSI drops the prerelease part
  (`0.2.1-ci.31` → ProductVersion `0.2.1.0`), and an MSI replaces only
  lower versions. So the next release's MSI (`0.2.2.0`) replaces a test
  build as it would replace 0.2.1. A test build named after the *next*
  version would share that release's MSI version and stay installed beside
  it.
- Installed over the 0.2.1 release, both MSIs stay registered (same
  version) until the next release removes both; uninstall Detent first
  for a clean test.
- "Apps & features" shows the test build's version; Detent's About and its
  updater show the version the binaries were built with.

## SmartScreen and antivirus

- **SmartScreen reputation is not bought by signing.** Artifact Signing, OV
  and EV certificates all start with no reputation; expect "Windows protected
  your PC" for weeks and hundreds of installs. Reputation is tied to the
  signing identity, so keep it stable. Say so in the README's install section.
- Submit every release's MSI and the three executables as **false
  positives** before announcing it:
  - Microsoft Defender: <https://www.microsoft.com/wdsi/filesubmission> (software developer submission)
  - Avast/AVG, Avira, Bitdefender, ESET, Kaspersky, Malwarebytes, Norton,
    Sophos, Trend Micro: each has a vendor "false positive" form; keep the
    links and ticket numbers in the maintainers' notes.
  - Check VirusTotal (by hash, don't upload unpublished builds).
- Expect PUA/"driver updater" classifications: some vendors class the whole
  category as unwanted. Point them to the README's "what Detent never does"
  and the source.

## Testing the update path

On Linux:

```sh
scripts/build-windows.sh                       # or reuse dist/windows/*.exe
cargo xtask dist --no-build                    # -> dist/windows/pkg/ (nupkg + feed, no installer)
cargo xtask sign-feed dist/windows/pkg/releases.win.json \
    --key ~/.config/detent-dev-keys/detent-dev.key
XWIN_ACCEPT_LICENSE=1 cargo xwin build --target x86_64-pc-windows-msvc \
    -p detent-update --example update-selftest # debug: trusts the dev key
cp target/x86_64-pc-windows-msvc/debug/examples/update-selftest.exe \
   dist/windows/*.exe scripts/win-tests/pkg.ps1 dist/windows/pkg/
```

On the Windows PC (no admin, installs nothing):

```powershell
mkdir C:\detent-test\pkg; cd C:\detent-test\pkg
scp you@build-host:detent/dist/windows/pkg/* .
powershell -ExecutionPolicy Bypass -File .\pkg.ps1 -Version 0.1.0
```

It checks the version resources, manifests and icons of the three exes, the
package contents (licences included, no per-user installer), the feed
signature (and a tampered copy), package hash checks, the publisher pin
against a real Microsoft-signed file, acceptance on the signed feed alone with no pin, the
helper's GitHub check of the real v0.2.1 release through its own HTTPS (no
proxy, compiled-in roots; needs the network), and that `detent-app.exe`
exits at once on Velopack's install hook. None of it applies an update; the
next test does.

### A real update, in CI

The CI job **Windows (a real self-update)** installs, updates, breaks and
removes Detent on GitHub's disposable, elevated runner, and a release can't
be built unless it passed. `scripts/win-tests/self-update-build.sh` builds
and packs three versions; `scripts/win-tests/self-update.ps1` installs the
oldest MSI and then checks that

- the update puts every file of the new version in place with the MSI's own
  permissions, a standard user can start it and change nothing, the app is
  started again, and nothing is left in the staging folders;
- a newer MSI replaces an updated copy, and uninstalling removes everything;
- the old version stays, complete and working, when the package is damaged,
  a driver install is running, or a file is locked;
- a helper killed while it replaces files is put right by the next helper
  start, and by the next update.

**Known gap:** an MSI *older* than the updated copy. An update changes the
version Windows shows, not the version the MSI was registered with, so the
0.2.3 MSI run over a 0.2.2 that updated itself to 0.2.4 goes ahead, keeps the
newer programs instead of its own, and then removes them with the old
product: Detent's programs are gone until an MSI is run again. Tell people
to install the newest MSI. (An MSI of the same or a newer version is fine.)

Never run it on a PC anyone uses. Its builds have the `update-test` feature:
the folder `C:\detent-update-test` stands in for GitHub, so GitHub's own
answers, HTTPS and the release list are not part of it (the unit tests and
`pkg.ps1` cover those), and the runner is always elevated, so no UAC prompt
appears. The feature doesn't compile in a release build, and the release
workflow refuses binaries that contain its marker.

**Why the MSI is built on Windows only:** `vpk` can cross-pack the nupkg and
feed from Linux (`vpk [win] pack`), but its `--msi` option (WiX, bundled with
vpk) exists only when vpk runs on Windows. The release workflow's Windows job
builds it; Velopack's per-user `Setup.exe` and portable zip are deleted by
`cargo xtask dist` in both cases, because Detent must never run from a
user-writable folder (REVIEW C3).
