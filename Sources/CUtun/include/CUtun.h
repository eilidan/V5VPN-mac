#ifndef CUTUN_H
#define CUTUN_H

/// Create a macOS utun interface for the com.apple.network.utun control.
/// Returns a file descriptor on success (and copies the interface name such as
/// "utun4" into `name`), or -1 with errno set.
int v5vpn_open_utun(char *name, int name_len);

#endif
