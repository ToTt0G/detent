# Releasing Detent

How a Detent release is built, signed and published, and how the two trust
anchors (the **feed key** and the **code-signing identity**) are created and
kept. Read [THREAT_MODEL.md](THREAT_MODEL.md) T5 and [REVIEW.md](REVIEW.md)
C5/I1 first: whoever controls either anchor can ship code to every user, into
an app with an elevation path.

## What protects an update

The app (`detent-update`) applies an update only when **all** of these hold,
and the elevated helper checks them **again** on its own admin-only copy:

1. `releases.win.json` carries a valid **minisign** signature from a key
   compiled into the binary (`crates/update/keys/release.pub`), with the
   signed trusted comment `detent-feed v1 channel=win timestamp=<unix>`, and
   the timestamp is not older than the newest feed already seen.
2. The package's size and SHA-256 match that signed feed.
3. **Every** executable in the package (ours, Velopack's `Squirrel.exe` and
   the execution stub) has a valid Authenticode signature from the pinned
   publisher identity (`crates/update/src/trust.rs`).

Until the release key and a publisher pin exist, release builds trust no key
and pin no publisher, so **they refuse every update** (fail closed). Debug
builds also trust the dev key and honour `DETENT_DEV_SKIP_AUTHENTICODE=1`.

The updater only touches Detent itself: it downloads at most one feed per day
(`Updater::due`), sends no ids or telemetry, honours the "Check for updates"
setting, and never applies anything without the user's click.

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

### 2. Feed-key ceremony

The feed key is the second anchor. It should **never be on GitHub** in the
default setup.

1. On an offline (or freshly booted, network-off) machine with this repo and
   the Rust toolchain: `cargo xtask keygen --out <usb>/detent-feed-key`.
   Type a long password twice (a passphrase from a password manager).
2. Back up `detent-feed.key` (encrypted) to two separate offline media; store
   the password separately from them.
3. Append `detent-feed.pub` to `crates/update/keys/release.pub` and commit it
   on its own ("update: release feed key <key id>"), reviewed by a second
   maintainer if there is one.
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
3. **Tag:** `git tag -s v0.2.0 && git push origin v0.2.0`. The `Release`
   workflow runs: checks, `cargo deny`, SBOM → Windows build → signing (if
   enabled) → Velopack pack (per-machine MSI + full nupkg + feed) →
   provenance attestations → a **draft** GitHub release.
4. **Approve** the `release` environment when asked.
5. **Sign the feed offline** (default): download `releases.win.json` from the
   draft, check it lists the version and hashes you expect
   (`gh attestation verify releases.win.json --repo <owner>/detent`), then
   `cargo xtask sign-feed releases.win.json --key <usb>/detent-feed-key/detent-feed.key`
   and upload `releases.win.json.minisig` to the draft.
6. **Publish** the draft. GitHub's `releases/latest/download/` now serves the
   new feed; installed apps pick it up within a day.
7. **winget:** fill in `packaging/winget/` and open a PR to
   microsoft/winget-pkgs (see its README).
8. **AV submissions** (below), the same day.

Never re-upload changed files to a published release: make a new version.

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
scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/pkg/* .
powershell -ExecutionPolicy Bypass -File .\pkg.ps1 -Version 0.1.0
```

It checks the version resources, manifests and icons of the three exes, the
package contents (licences included, no per-user installer), the feed
signature (and a tampered copy), package hash checks, the publisher pin
against a real Microsoft-signed file, fail-closed behaviour with no pin, and
that `detent-app.exe` exits at once on Velopack's install hook.

**Why the MSI is built on Windows only:** `vpk` can cross-pack the nupkg and
feed from Linux (`vpk [win] pack`), but its `--msi` option (WiX, bundled with
vpk) exists only when vpk runs on Windows. The release workflow's Windows job
builds it; Velopack's per-user `Setup.exe` and portable zip are deleted by
`cargo xtask dist` in both cases, because Detent must never run from a
user-writable folder (REVIEW C3).
