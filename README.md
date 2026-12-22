# vpnswitch

A switch for macOS: no connection unless your VPN is on.

VPNs drop. When that happens, macOS quietly carries on over the normal
connection, and you may be on some site with your real address before you
notice. With vpnswitch on, the connection stops instead, and a notification
tells you why.

It covers either the whole Mac or only the apps you choose, for example just
Chrome. It works next to any VPN that creates a tunnel (Hiddify, NordVPN,
WireGuard, OpenVPN, Tailscale with an exit node, the one built into macOS, ...)
and never starts, stops or changes the VPN itself.

macOS only, version 13 or later.

## Install

Needs Apple's developer tools (`xcode-select --install`).

```sh
git clone https://github.com/NikolaiGorovikov/vpnswitch.git
cd vpnswitch
./install.sh        # asks for your Mac password once
```

## Use

### The whole Mac

```sh
vpnswitch on        # nothing gets out except through a VPN
vpnswitch off
```

`on` checks that the internet still works through a connected VPN, and undoes
itself if it does not. The switch stays as you left it, also after a restart.

### Only some apps

```sh
vpnswitch open chrome                 # this app may only use the VPN
vpnswitch open "Google Chrome" https://example.com
vpnswitch run curl https://example.com  # the same for a terminal command
```

If the VPN drops, that app loses its connection and the rest of the Mac goes on
without the VPN. A running app cannot be covered afterwards, so quit it first.

The app stays chosen until `vpnswitch off`. If it is then opened in the usual
way, from the Dock or by clicking a link, it runs without its own protection.
vpnswitch notices, tells you, and covers the whole Mac until that app is closed.

### Check

```sh
vpnswitch           # what is covered, and is the VPN on?
vpnswitch test      # try to get out around the VPN
```

`test` does what an app does when the VPN is gone, while your VPN stays
connected. Web connections must say `blocked`.

### If a VPN cannot reconnect

While the whole Mac is covered, VPN clients are recognised and let through. If
yours still cannot connect:

- `vpnswitch lookups` allows name lookups for 60 seconds, so the client can find
  its server.
- `vpnswitch allow /Applications/Some.app` marks an app as a VPN client.

## How it works

vpnswitch loads rules into macOS's own packet filter, `pf`. There is no kernel
extension.

**The rules do not wait for the VPN to drop.** They are loaded the whole time and
say that traffic may use a tunnel interface but not Wi-Fi or Ethernet. When the
tunnel disappears, there is nothing to react to, so there is no gap for apps. If
the background service stops, the kernel keeps the rules.

**Whole Mac.** Everything is blocked outside the tunnel except what a VPN client
needs to connect. With the VPN on, the local network works too, except for DNS
lookups through your router. With it off, the local network is blocked as well.

**Chosen apps.** `pf` cannot match an app, but it can match the group a program
runs under. `vpnswitch open` starts the app in a group of its own, `_vpnswitch`;
all its helper processes inherit the group and cannot leave it. One rule blocks
that group outside the tunnel. Before anything starts, a test connection from
inside the group has to fail.

A small service runs as root to keep the rules loaded, allow VPN clients
through and send the notifications. `vpnswitch` itself needs no password.

## Limits

- **The VPN must create a tunnel.** Modes that only set a system proxy count as
  "no VPN". L2TP is not supported.
- **What the VPN client sends itself is allowed.** If it is set to open some
  sites directly, those still go out without the VPN.
- **Name lookups of chosen apps.** macOS does lookups in a shared service, so
  without a VPN the *name* of a site can still be looked up directly. The
  connection to the site is blocked.
- **DNS proxies.** Some security software (Cisco Secure Client, for example)
  resends all lookups as a system service. `vpnswitch test` then says `relayed`.
  Normal lookups still use the VPN while it is on.
- **Apple's apps and WebKit.** Safari and other apps that leave their networking
  to macOS services cannot be covered alone. Use `vpnswitch on`. The same goes
  for downloads an app hands to macOS to finish in the background.
- **System services.** With the whole Mac covered, services running as root (not
  your apps) can send something for a fraction of a second when the VPN drops,
  and during the first seconds after the Mac starts.
- **Connecting.** For up to 30 seconds after some VPN clients start, and for 60
  after `vpnswitch lookups`, other programs' name lookups can get out too.
- **Wi-Fi with a login page.** Switch off, log in, connect the VPN, switch on.
- It hides your address, not your identity: cookies, accounts and location
  permissions still tell a site who and where you are.
- It guards against accidents, not against malicious software on the Mac.

## Alternatives

- Many VPN apps have a kill switch for their own connection.
  [Mullvad](https://mullvad.net/en/help/using-mullvad-vpn-app)'s lockdown mode
  also blocks while it is disconnected.
- [NordVPN](https://support.nordvpn.com/hc/en-us/articles/19509682644369)'s App
  Kill Switch closes chosen apps when the connection drops.
- [killswitch](https://github.com/vpn-kill-switch/killswitch) also uses `pf` and
  works with different VPNs. It allows the address of the current VPN server.
- [VPNonly](https://github.com/kanishkdan/vpnonly) sends only chosen apps through
  a WireGuard VPN, using the same group technique.

## Remove

```sh
./uninstall.sh      # works without internet, and lifts the blocking
```

## Development

`swift build` and `swift test` (needs Xcode). The tests run packets through the
rules exactly as `pfctl` parses them, and rehearse the VPN going away with a
pretend firewall, so they need no root and change nothing. The service's log is
`/var/log/vpnswitch.log`.
