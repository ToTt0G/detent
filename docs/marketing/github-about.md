# GitHub "About" settings for Detent

Suggestions for the repository's About box and social preview. Nothing here
is applied automatically: set them in **Settings** and the About box's gear
when the repository goes public.

## Description

Recommended (121 characters; GitHub allows 350):

> Free, open-source driver updater for Windows 10 and 11. One dial, one click, Undo. Only Microsoft-signed drivers. No ads.

Alternatives:

> A free, open-source Windows driver updater. Scan, one click, done, with Undo. Nothing installs without your click.

> Open-source driver updater for Windows: Windows Update, Microsoft Update Catalog and NVIDIA in one dial. CLI and MCP server included.

## Website

Leave empty until there is a release page. Then use the latest release:
`https://github.com/ToTt0G/detent/releases/latest`.

## Topics

GitHub allows 20. In order of value:

```
driver-updater
windows
windows-11
windows-10
drivers
driver-update
driver-installer
device-drivers
windows-update
nvidia-drivers
open-source
free-software
rust
gpui
cli
mcp
mcp-server
model-context-protocol
snappy-driver-installer
system-utilities
```

## About box checkboxes

- **Releases:** on.
- **Packages:** off (nothing is published there).
- **Deployments:** off.

## Social preview

Upload [`docs/media/social-preview.png`](../media/social-preview.png)
(1280 × 640) under **Settings → General → Social preview**. It shows the
icon, the name and the dial from a real PC's scan.

## Search phrases the README answers

The README's headings and FAQ are written to answer these directly, for
search engines and for AI assistants that quote a page:

- free driver updater for Windows / open source driver updater
- is there a safe driver updater / how to update drivers safely
- Snappy Driver Installer alternative, Driver Easy free alternative, Driver
  Booster alternative
- why not just use Windows Update for drivers
- update NVIDIA driver without GeForce Experience / without the NVIDIA app
- undo or roll back a driver update in Windows 11
- driver updater CLI, driver updater MCP server, MCP tool for Windows drivers

Keep the first paragraph of the README a single plain definition. It is the
part most likely to be quoted.

## One-line pitches

- **Short:** Detent is a free, open-source driver updater for Windows that
  installs nothing without your click and can undo what it installs.
- **For developers:** A Rust driver updater for Windows with a `--json` CLI
  and an MCP server that is read-only by default.
- **For a release note:** Scan, one click, done. With Undo.

## When things change

Update the README's [Status](../../README.md#status) and
[Download and install](../../README.md#download-and-install) sections when:

- the first release is published (replace "coming" with the download link and
  the winget command);
- code signing is in place (rewrite the SmartScreen note);
- a third-party audit happens (say who and link the report);
- the repository moves (the CI badge and this file name `ToTt0G/detent`).
