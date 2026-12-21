# Security policy

Detent runs an elevated helper that installs kernel drivers, so we treat
security reports as the highest priority.

## Reporting a vulnerability

Please **do not open a public issue.** Use GitHub's private vulnerability
reporting ("Security" tab → "Report a vulnerability") on the Detent repository.
Include what you found, how to reproduce it, and the Detent version.

We aim to acknowledge reports within 3 days and to ship a fix or mitigation for
confirmed high-severity issues within 30 days. We will credit you in the
release notes unless you ask us not to.

## Scope

In scope, especially:

- Anything that lets a non-administrator process make `detent-helper.exe`
  install, remove or roll back a driver without the interactive user's
  confirmation in the helper's own window (confused deputy).
- Tampering with files between verification and install (staging, TOCTOU).
- Getting the app or helper to load code from a user-writable location.
- Bypassing app-update authenticity checks (feed signature, publisher pin).
- Policy bypasses: getting an older, blocklisted or firmware driver into
  "Update all".
- Prompt-injection paths through device names or driver titles in CLI/MCP output.

Out of scope: attacks that already require administrator rights (an admin can
install drivers directly), and vulnerabilities in third-party drivers
themselves (report those to the vendor; we can add them to our blocklist).

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the model these rules come from.

## Supported versions

Only the latest release receives security fixes.
