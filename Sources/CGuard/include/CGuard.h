#pragma once

// The group of programs that may only use a VPN. install.sh reads the number
// from this line too.
#ifndef VPNSWITCH_GUARD_GID
#define VPNSWITCH_GUARD_GID 39117
#endif

int vpnswitch_guard(int argc, char *const argv[]);
