#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
commit=$(sed -n 's/^commit = "\(.*\)"/\1/p' mdk.pin)
prepare_session_clock() {
  if [[ -f build/session-clock.sha256 ]]; then
    sha256sum -c build/session-clock.sha256 >/dev/null
    return 0
  fi
  python3 tool/patch_session_clock.py build/mdk
  sha256sum tool/patch_session_clock.py > build/session-clock.sha256
}
repository=$(sed -n 's/^repository = "\(.*\)"/\1/p' mdk.pin)
if [[ -f build/mdk/.facade-patched ]]; then
  test "$(git -C build/mdk rev-parse HEAD)" = "$commit"
  sha256sum -c build/patches.sha256 >/dev/null
  prepare_session_clock
  exit 0
fi
mkdir -p build
if [[ ! -d build/mdk/.git ]]; then
  git clone --no-checkout --no-hardlinks "${MDK_SOURCE:-$repository}" build/mdk
fi
git -C build/mdk checkout --detach "$commit"
for patch in patches/000[1-7]*.patch; do
  case "$patch" in
    patches/0004*) git -C build/mdk apply --exclude=Cargo.toml "$root/$patch" ;;
    *) git -C build/mdk apply "$root/$patch" ;;
  esac
done
sha256sum patches/000[1-7]*.patch > build/patches.sha256
# Patch 0007 names two build-only workspace members; their implementations are not linked.
for member in spike persist; do
  directory="build/mdk/crates/mdk-wasm-$member"
  mkdir -p "$directory/src"
  cat > "$directory/Cargo.toml" <<EOF
[package]
name = "mdk-wasm-$member"
version = "0.0.0"
edition.workspace = true
license.workspace = true
publish = false
EOF
  touch "$directory/src/lib.rs"
done
prepare_session_clock
touch build/mdk/.facade-patched
