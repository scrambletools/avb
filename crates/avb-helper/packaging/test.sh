#!/bin/bash
# test.sh OUT: installs the unsigned package on a throwaway Mac, and uses it from a sandboxed app.
set -euo pipefail
cd "$(dirname "$0")"
[ "${CI:-}" = true ] || { echo "Only on a CI machine: it changes the system." >&2; exit 1; }
out=$1
HELPER_FEATURES=any-signature ./build.sh "$out"
cargo build --locked -p avb-helper --example sandboxed --features any-signature --target-dir "$out/target"
app=$out/Sandboxed.app
./app.sh "$out" -
use() { perl -e 'alarm shift; exec @ARGV or die' 120 "$app/Contents/MacOS/sandboxed" feth0 feth1; }

sw_vers
for port in feth0 feth1; do sudo ifconfig $port create; done
sudo ifconfig feth0 peer feth1
for port in feth0 feth1; do sudo ifconfig $port up; done

echo "# Without the helper"
if use; then echo "it worked with no helper" >&2; exit 1; fi
pkgutil --expand "$out"/avb-helper-*.pkg "$out/expanded"
cmp resources/welcome.txt "$out/expanded/Resources/welcome.txt"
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
