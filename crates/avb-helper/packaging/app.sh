#!/bin/bash
# app.sh OUT IDENTITY: a sandboxed app around the example already built in OUT/target, signed as IDENTITY ("-" for ad hoc).
set -euo pipefail
out=$1 identity=$2 app=$1/Sandboxed.app
rm -rf "$app"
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
codesign -f -s "$identity" --entitlements "$out/app.entitlements" "$app"
