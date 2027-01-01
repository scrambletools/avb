#!/bin/bash
# build.sh OUT: the installer package, unsigned unless APPLICATION_IDENTITY and INSTALLER_IDENTITY name certificates.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p "$1"
out=$(cd "$1" && pwd)
export MACOSX_DEPLOYMENT_TARGET=12.0
version=$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -1)
application=${APPLICATION_IDENTITY:--} installer=${INSTALLER_IDENTITY:-}
root=$out/root folder="$out/root/Library/Application Support/Scramble Tools/AVB Helper"
built=()
for arch in aarch64 x86_64; do
    cargo build --release --locked -p avb-helper --bin avb-helper --target "$arch-apple-darwin" \
        ${HELPER_FEATURES:+--features "$HELPER_FEATURES"} --target-dir "$out/target"
    built+=("$out/target/$arch-apple-darwin/release/avb-helper")
done
rm -rf "$root"
cp -R root "$root"
mkdir -p "$folder"
lipo -create "${built[@]}" -output "$folder/avb-helper"
install -m 755 devices.sh uninstall.sh "$folder"
stamp=--timestamp
[ "$application" != - ] || stamp=--timestamp=none
codesign -f -o runtime "$stamp" -s "$application" -i run.scramble.avb-helper "$folder/avb-helper"
pkgbuild --root "$root" --scripts scripts --identifier run.scramble.avb-helper --version "$version" \
    --ownership recommended "$out/component.pkg"
cat >"$out/distribution.xml" <<D
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>AVB Helper</title>
    <welcome file="welcome.txt" mime-type="text/plain"/>
    <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
    <domains enable_localSystem="true"/>
    <volume-check><allowed-os-versions><os-version min="12.0"/></allowed-os-versions></volume-check>
    <choices-outline><line choice="all"/></choices-outline>
    <choice id="all"><pkg-ref id="run.scramble.avb-helper"/></choice>
    <pkg-ref id="run.scramble.avb-helper" version="$version">component.pkg</pkg-ref>
</installer-gui-script>
D
productbuild --distribution "$out/distribution.xml" --package-path "$out" --resources resources \
    ${installer:+--sign "$installer"} "$out/avb-helper-$version.pkg"
