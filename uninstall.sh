#!/bin/bash
# Remove vpnswitch completely and lift its blocking. Needs no internet.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo /bin/bash "$0"

LABEL="com.nikolajgorovikov.vpnswitch"
FOLDER="/Library/Application Support/VPNSwitch"
COMMAND="/usr/local/bin/vpnswitch"

launchctl bootout "system/$LABEL" 2>/dev/null || true
for _ in $(seq 50); do
  launchctl print "system/$LABEL" >/dev/null 2>&1 || break
  sleep 0.1
done
if [ -x "$FOLDER/vpnswitch" ]; then
  "$FOLDER/vpnswitch" clear
else
  pfctl -a com.apple/000.vpnswitch -F rules
fi
[ "$(readlink "$COMMAND" || true)" != "$FOLDER/vpnswitch" ] || rm -f "$COMMAND"
rm -f "/Library/LaunchDaemons/$LABEL.plist" /var/run/vpnswitch.json /var/log/vpnswitch.log
rm -rf "$FOLDER"
dseditgroup -o delete -n . _vpnswitch 2>/dev/null || true
echo "vpnswitch is removed and the network is no longer restricted."
