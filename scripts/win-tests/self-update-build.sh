#!/usr/bin/env bash
# Builds what self-update.ps1 needs, on a Windows CI runner: three versions
# of Detent, packed as a release would be (MSI, .nupkg, feed), with the
# `update-test` feature ("GitHub" is a folder, crates/update/src/update_test.rs).
#
#   scripts/win-tests/self-update-build.sh <out dir>
#
# <out>/old is the workspace's version, <out>/new and <out>/newer are the
# next two patch versions. It rewrites Cargo.toml's version, so run it in a
# disposable checkout only. Needs vpk on the PATH.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$1"
bin=target/update-test

version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
IFS=. read -r major minor patch <<<"${version%%-*}"

for step in 0:old 1:new 2:newer; do
  v="$major.$minor.$((patch + ${step%%:*}))"
  dir="$out/${step##*:}"
  echo "::group::$dir: Detent $v"
  sed -i "0,/^version = \".*\"\$/s//version = \"$v\"/" Cargo.toml
  # The same packages each time: Cargo then rebuilds only what has the
  # version in it.
  cargo build --profile update-test --features detent-update/update-test \
    -p detent-app -p detent-cli -p detent-helper --bins \
    -p xtask -p detent-update --example update-now
  mkdir -p "$dir/bin"
  # Neither ends up in a package. update-now updates the old version, so it
  # must be that version itself.
  if [ "$v" = "$version" ]; then
    cp "$bin/xtask.exe" "$bin/examples/update-now.exe" "$out/"
  fi
  cp "$bin"/{detent-app,detent,detent-helper}.exe "$dir/bin/"
  # The release workflow looks for this text to refuse a test build; if it
  # ever stopped being in one, that check would check nothing.
  grep -q 'detent-update-test' "$dir/bin/detent-helper.exe"
  "$out/xtask.exe" dist --bin-dir "$dir/bin" --out "$dir/pkg" --version "$v"
  echo "$v" >"$dir/version.txt"
  echo "::endgroup::"
done
ls -l "$out"/*/pkg
