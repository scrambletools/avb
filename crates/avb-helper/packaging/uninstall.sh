#!/bin/sh
# Removes the AVB helper: run it with sudo.
[ "$(id -u)" = 0 ] || { echo "Run it with sudo." >&2; exit 1; }
for user in $(ps -axo uid=,comm= | awk '$2 ~ /loginwindow$/ {print $1}' | sort -u); do
    launchctl bootout "gui/$user/run.scramble.avb-helper" 2>/dev/null
done
launchctl bootout system/run.scramble.avb-helper.devices 2>/dev/null
rm -f /Library/LaunchAgents/run.scramble.avb-helper.plist /Library/LaunchDaemons/run.scramble.avb-helper.devices.plist
rm -rf "/Library/Application Support/Scramble Tools/AVB Helper"
rmdir "/Library/Application Support/Scramble Tools" 2>/dev/null
pkgutil --forget run.scramble.avb-helper >/dev/null
echo "The AVB helper is removed. The access_bpf group stays, as other apps may use it."
