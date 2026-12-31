#!/bin/bash
# test.sh OUT: installs the unsigned package on a throwaway Mac, and uses it from a sandboxed app.
set -euo pipefail
cd "$(dirname "$0")"
[ "${CI:-}" = true ] || { echo "Only on a CI machine: it changes the system." >&2; exit 1; }
out=$1
HELPER_FEATURES=any-signature ./build.sh "$out"
cargo build --locked -p avb-helper --example sandboxed --features any-signature --target-dir "$out/target"
app=$out/Sandboxed.app
mkdir -p "$app/Contents/MacOS"
cp "$out/target/debug/examples/sandboxed" "$app/Contents/MacOS/sandboxed"
plutil -create xml1 "$app/Contents/Info.plist"
plutil -insert CFBundleIdentifier -string run.scramble.avb-helper.sandboxed "$app/Contents/Info.plist"
plutil -insert CFBundleExecutable -string sandboxed "$app/Contents/Info.plist"
plutil -insert CFBundlePackageType -string APPL "$app/Contents/Info.plist"
cat >"$out/app.entitlements" <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.application-groups</key><array><string>8EN7PJ4532.run.scramble.avb</string></array>
</dict></plist>
P
codesign -f -s - --entitlements "$out/app.entitlements" "$app"
use() { perl -e 'alarm shift; exec @ARGV or die' 120 "$app/Contents/MacOS/sandboxed" feth0 feth1; }

sw_vers
for port in feth0 feth1; do sudo ifconfig $port create; done
sudo ifconfig feth0 peer feth1
for port in feth0 feth1; do sudo ifconfig $port up; done

echo "# Without the helper"
if use; then echo "it worked with no helper" >&2; exit 1; fi
echo "# With it"
sudo installer -pkg "$out"/avb-helper-*.pkg -target /
ls -l /dev/bpf0 /dev/bpf63
use
echo "# After the helper was killed"
pkill -x avb-helper
SECONDS=0
until use; do [ $SECONDS -lt 30 ] || exit 1; done
echo "back after $SECONDS s"
echo "# Installed again over itself"
sudo installer -pkg "$out"/avb-helper-*.pkg -target /
use
echo "# With no app for a while"
sleep 45
if pgrep -x avb-helper; then echo "it did not stop" >&2; exit 1; fi
use
echo "# Removed"
sudo "/Library/Application Support/Scramble Tools/AVB Helper/uninstall.sh"
if use; then echo "it worked after its removal" >&2; exit 1; fi
if ls /Library/Launch*/run.scramble.avb-helper*; then echo "files stayed" >&2; exit 1; fi
