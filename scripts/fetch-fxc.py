#!/usr/bin/env python3
"""Fetch Microsoft's fxc.exe (and d3dcompiler_47.dll) from the Windows SDK.

GPUI's D3D11 renderer embeds HLSL shaders compiled by fxc.exe, which only runs
on Windows. On Linux we take the genuine binaries from the Windows SDK
installer packages that Visual Studio's own manifest points at (the same CDN
that cargo-xwin/xwin use) and run them under Wine. Output is byte-identical to
a native Windows build.

Requires: python3, curl-free (urllib), msiextract (msitools).
Licence: by running this you accept the Microsoft Windows SDK licence, the same
one cargo-xwin asks you to accept (XWIN_ACCEPT_LICENSE=1).

Usage: fetch-fxc.py <dest-dir>     (default ~/.cache/detent/fxc)
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, urllib.request

SDK_PACKAGE = "Win11SDK_10.0.26100"
MSI = "Windows SDK for Windows Store Apps Tools-x86_en-us.msi"
CHANNEL = "https://aka.ms/vs/17/release/channel"


def get(url):
    if not url.startswith("https://"):
        sys.exit(f"refused non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "detent-build"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main():
    if os.environ.get("XWIN_ACCEPT_LICENSE") not in ("1", "true"):
        sys.exit("Set XWIN_ACCEPT_LICENSE=1 to accept the Microsoft Windows SDK licence.")
    dest = os.path.expanduser(sys.argv[1] if len(sys.argv) > 1 else "~/.cache/detent/fxc")
    if os.path.isfile(os.path.join(dest, "fxc.exe")):
        print(dest)
        return
    channel = json.loads(get(CHANNEL))
    vsman_url = next(
        i["payloads"][0]["url"]
        for i in channel["channelItems"]
        if i["id"] == "Microsoft.VisualStudio.Manifests.VisualStudio"
    )
    manifest = json.loads(get(vsman_url))
    pkg = next(p for p in manifest["packages"] if p["id"] == SDK_PACKAGE)
    payloads = {p["fileName"].replace("\\", "/").split("/")[-1]: p for p in pkg["payloads"]}

    work = tempfile.mkdtemp(prefix="detent-fxc-")
    try:
        def fetch(name):
            p = payloads[name]
            data = get(p["url"])
            if hashlib.sha256(data).hexdigest().lower() != p["sha256"].lower():
                sys.exit(f"sha256 mismatch for {name}")
            with open(os.path.join(work, name), "wb") as f:
                f.write(data)

        fetch(MSI)
        # The MSI references external .cab files by name; fetch the ones it names.
        with open(os.path.join(work, MSI), "rb") as f:
            raw = f.read()
        cabs = sorted({m.decode() for m in re.findall(rb"[0-9a-f]{32}\.cab", raw)})
        for cab in cabs:
            if cab in payloads:
                fetch(cab)
        out = os.path.join(work, "x")
        os.makedirs(out)
        subprocess.run(["msiextract", "-C", out, os.path.join(work, MSI)],
                       check=True, stdout=subprocess.DEVNULL)
        found = {}
        for root, _, files in os.walk(out):
            if "/x64" in root.replace("\\", "/"):
                for f in files:
                    if f.lower() in ("fxc.exe", "d3dcompiler_47.dll"):
                        found[f.lower()] = os.path.join(root, f)
        if "fxc.exe" not in found:
            sys.exit("fxc.exe not found in SDK package")
        os.makedirs(dest, exist_ok=True)
        for name, path in found.items():
            shutil.copy2(path, os.path.join(dest, name))
        print(dest)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
