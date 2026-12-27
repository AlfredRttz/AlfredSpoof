#ifndef ALFREDSPOOF_NET_BYPASS_H
#define ALFREDSPOOF_NET_BYPASS_H

#include <stddef.h>
#include <sys/socket.h>

int net_is_virtual_iface(const char *ifname);
int net_is_loopback_addr(const struct sockaddr *sa);
int net_has_active_tun(char *out_name, size_t cap);
int net_bind_device(int fd, const char *ifname);

/*
 * Detects the real physical egress interface and matching source IP address,
 * skipping TUN/VPN/container interfaces (tun*, utun*, sing*, throne*, clash*, wg*, etc.).
 * Returns:
 *   0 = found (out_iface, out_src, out_src_len populated)
 *   1 = disabled (forced_iface is "off"/"none")
 *  -1 = not found
 */
int net_detect_physical_route(
    int family,
    const char *forced_iface,
    char *out_iface,
    size_t iface_cap,
    struct sockaddr_storage *out_src,
    socklen_t *out_src_len
);

#endif
