#!/bin/bash
# test-signed.sh OUT: whether the helper and an app, signed as APPLICATION_IDENTITY, take each other and no other; unsigned, whether they refuse.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
[ "${CI:-}" = true ] || { echo "Only on a CI machine: it changes the system." >&2; exit 1; }
out=$1 identity=${APPLICATION_IDENTITY:--} failed=0
app=$out/Sandboxed.app
helper="/Library/Application Support/Scramble Tools/AVB Helper/avb-helper"
if [ "$identity" = - ]; then own=refused; else own=taken; fi

expect() {
    local wanted=$1 got=refused
    echo "# $2"
    for _ in 1 2 3; do
        if perl -e 'alarm shift; exec @ARGV or die' 60 "$app/Contents/MacOS/sandboxed" feth0 feth1; then got=taken; break; fi
    done
    if [ "$got" = "$wanted" ]; then echo "PASS: $got"; else echo "FAIL: $got, not $wanted"; failed=1; fi
}

./build.sh "$out" || exit 1
cargo build --locked -p avb-helper --example sandboxed --target-dir "$out/target" || exit 1
./app.sh "$out" "$identity" || exit 1
codesign --verify --strict --verbose=2 "$app" "$out/root$helper" || failed=1
codesign -dvv "$out/root$helper" 2>&1 | grep -E '^(Identifier|Authority|TeamIdentifier|Timestamp|CodeDirectory)'
pkgutil --check-signature "$out"/avb-helper-*.pkg

for port in feth0 feth1; do sudo ifconfig $port create; done 2>/dev/null
sudo ifconfig feth0 peer feth1
for port in feth0 feth1; do sudo ifconfig $port up; done
sudo installer -pkg "$out"/avb-helper-*.pkg -target / || failed=1

expect $own "The app and the helper, both with the same signature"
./app.sh "$out" - || failed=1
expect refused "The app with no signature of the team's"
./app.sh "$out" "$identity" || failed=1
sudo codesign -f -s - -i run.scramble.avb-helper "$helper" || failed=1
pkill -x avb-helper
expect refused "The helper with no signature of the team's"
sudo installer -pkg "$out"/avb-helper-*.pkg -target / || failed=1
expect $own "The helper installed again"
sudo "$(dirname "$helper")/uninstall.sh"
exit $failed
