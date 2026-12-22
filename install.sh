#!/bin/bash
# Build vpnswitch and install its background service. Run it as yourself; it
# asks for your password once. Safe to run again after a change: a switch that
# is on stays on, and the network stays blocked in between.
set -euo pipefail
cd "$(dirname "$0")"

LABEL="com.nikolajgorovikov.vpnswitch"
FOLDER="/Library/Application Support/VPNSwitch"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
COMMAND="/usr/local/bin/vpnswitch"
GROUP="_vpnswitch"
GROUP_ID="$(sed -n 's/^#define VPNSWITCH_GUARD_GID //p' Sources/CGuard/include/CGuard.h)"

if [ "${1:-}" != "--as-root" ]; then
  [ "$(id -u)" -ne 0 ] || { echo "Run ./install.sh without sudo." >&2; exit 1; }
  swift build -c release
  echo "Installing the service (needs your Mac password)..."
  sudo /bin/bash ./install.sh --as-root "$PWD/.build/release" "$(id -un)"
  echo
  "$COMMAND" status
  echo
  echo "Installed. Try: vpnswitch help"
  exit 0
fi

build="$2"
owner="$3"
if [ -e "$COMMAND" ] && [ "$(readlink "$COMMAND" || true)" != "$FOLDER/vpnswitch" ]; then
  echo "$COMMAND already exists and is something else; nothing was installed." >&2
  exit 1
fi

# The group that covered apps run in. It has no members and gives access to nothing.
current="$(dscl . -read "/Groups/$GROUP" PrimaryGroupID 2>/dev/null | awk '{print $2}' || true)"
if [ "$current" != "$GROUP_ID" ]; then
  if [ -n "$current" ] || [ -n "$(dscl . -search /Groups PrimaryGroupID "$GROUP_ID")" ]; then
    echo "The group $GROUP or its number $GROUP_ID is used by something else; nothing was installed." >&2
    exit 1
  fi
  dseditgroup -o create -n . -i "$GROUP_ID" -r "Programs that may only use a VPN (vpnswitch)" "$GROUP"
fi

mkdir -p /usr/local/bin
install -d -o root -g wheel -m 755 "$FOLDER"
install -o root -g wheel -m 755 "$build/vpnswitch" "$FOLDER/vpnswitch.new"
mv -f "$FOLDER/vpnswitch.new" "$FOLDER/vpnswitch"
# Setgid: whoever starts a program with it puts that program into the group.
install -o root -g "$GROUP_ID" -m 2755 "$build/vpnswitch-guard" "$FOLDER/vpnswitch-guard.new"
mv -f "$FOLDER/vpnswitch-guard.new" "$FOLDER/vpnswitch-guard"
# Only this folder belongs to the user: it is how `vpnswitch on` and `off`
# work without a password.
install -d -o "$owner" -g staff -m 755 "$FOLDER/control"
ln -sfn "$FOLDER/vpnswitch" "$COMMAND"

cat > "$PLIST" <<PLIST_END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$FOLDER/vpnswitch</string><string>daemon</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>1</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>/var/log/vpnswitch.log</string>
</dict>
</plist>
PLIST_END
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

launchctl bootout "system/$LABEL" 2>/dev/null || true
rm -f /var/run/vpnswitch.json
started=""
for _ in $(seq 20); do
  if launchctl bootstrap system "$PLIST" 2>/dev/null; then started=1; break; fi
  sleep 0.5
done
[ -n "$started" ] || { echo "launchd did not accept the service: $PLIST" >&2; exit 1; }
for _ in $(seq 50); do
  [ -e /var/run/vpnswitch.json ] && exit 0
  sleep 0.1
done
echo "The service did not start; see /var/log/vpnswitch.log" >&2
exit 1
