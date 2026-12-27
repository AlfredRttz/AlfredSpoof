#define _GNU_SOURCE
#include "net_bypass.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int starts_with_ci(const char *s, const char *prefix) {
    return strncasecmp(s, prefix, strlen(prefix)) == 0;
}

int net_is_virtual_iface(const char *ifname) {
    if (!ifname || !ifname[0]) return 1;
    if (strcasecmp(ifname, "lo") == 0) return 1;

    static const char *const skip_prefixes[] = {
        "tun", "tap", "utun", "tunl",
        "wg", "awg",
        "sing", "throne", "clash", "mihomo", "meta",
        "nekoray", "nekobox", "v2ray", "xray", "hiddify", "amnezia",
        "tailscale", "zt",
        "docker", "veth", "br-", "virbr",
    };
    for (size_t i = 0; i < sizeof(skip_prefixes) / sizeof(skip_prefixes[0]); i++) {
        if (starts_with_ci(ifname, skip_prefixes[i])) return 1;
    }
    return 0;
}

static int is_tun_vpn_iface(const char *ifname) {
    if (!ifname || !ifname[0]) return 0;
    static const char *const vpn_prefixes[] = {
        "tun", "utun", "wg", "awg", "sing", "throne", "clash",
        "mihomo", "nekoray", "nekobox", "hiddify", "amnezia", "tailscale",
    };
    for (size_t i = 0; i < sizeof(vpn_prefixes) / sizeof(vpn_prefixes[0]); i++) {
        if (starts_with_ci(ifname, vpn_prefixes[i])) return 1;
    }
    return 0;
}

int net_is_loopback_addr(const struct sockaddr *sa) {
    if (!sa) return 0;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        uint32_t h = ntohl(in->sin_addr.s_addr);
        return (h >> 24) == 127u;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        return IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr);
    }
    return 0;
}

int net_has_active_tun(char *out_name, size_t cap) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas) return 0;
    int found = 0;
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        if (!(ifa->ifa_flags & IFF_UP)) continue;
        if (is_tun_vpn_iface(ifa->ifa_name)) {
            if (out_name && cap > 0) snprintf(out_name, cap, "%s", ifa->ifa_name);
            found = 1;
            break;
        }
    }
    freeifaddrs(ifas);
    return found;
}

int net_bind_device(int fd, const char *ifname) {
    if (fd < 0) return -1;
    if (!ifname || !ifname[0]) {
        return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "", 0);
    }
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(strlen(ifname) + 1));
}

static int get_iface_addr(
    const char *ifname,
    int family,
    struct sockaddr_storage *out_src,
    socklen_t *out_src_len
) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas) return -1;

    int found = 0;
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != family) continue;
        if (!(ifa->ifa_flags & IFF_UP)) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;

        if (family == AF_INET) {
            struct sockaddr_in *in = (struct sockaddr_in *)ifa->ifa_addr;
            uint32_t h = ntohl(in->sin_addr.s_addr);
            if ((h >> 24) == 127u || h == 0u) continue;
            memset(out_src, 0, sizeof(*out_src));
            memcpy(out_src, in, sizeof(*in));
            ((struct sockaddr_in *)out_src)->sin_port = 0;
            *out_src_len = sizeof(*in);
            found = 1;
            break;
        }
        if (family == AF_INET6) {
            struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&in6->sin6_addr)) continue;
            memset(out_src, 0, sizeof(*out_src));
            memcpy(out_src, in6, sizeof(*in6));
            ((struct sockaddr_in6 *)out_src)->sin6_port = 0;
            *out_src_len = sizeof(*in6);
            found = 1;
            break;
        }
    }

    freeifaddrs(ifas);
    return found ? 0 : -1;
}

static int find_default_v4_iface(char *out_iface, size_t iface_cap, struct sockaddr_storage *out_src, socklen_t *out_src_len) {
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return -1;

    char line[512];
    char best_gw_if[IFNAMSIZ] = {0};
    unsigned long best_gw_metric = ~0UL;
    char best_up_if[IFNAMSIZ] = {0};
    unsigned long best_up_metric = ~0UL;

    /* Skip header */
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        char iface[IFNAMSIZ];
        unsigned long dest = 0, gw = 0, flags = 0, refcnt = 0, use = 0, metric = 0, mask = 0;
        if (sscanf(line, "%15s %lx %lx %lx %lu %lu %lu %lx",
                   iface, &dest, &gw, &flags, &refcnt, &use, &metric, &mask) < 8) {
            continue;
        }
        if (dest != 0 || mask != 0) continue;
        if (!(flags & 0x1UL)) continue; /* RTF_UP */
        if (net_is_virtual_iface(iface)) continue;

        struct sockaddr_storage tmp;
        socklen_t tmp_len = 0;
        if (get_iface_addr(iface, AF_INET, &tmp, &tmp_len) != 0) continue;

        if ((flags & 0x2UL) && metric < best_gw_metric) { /* RTF_GATEWAY */
            best_gw_metric = metric;
            snprintf(best_gw_if, sizeof(best_gw_if), "%s", iface);
        } else if (metric < best_up_metric) {
            best_up_metric = metric;
            snprintf(best_up_if, sizeof(best_up_if), "%s", iface);
        }
    }
    fclose(f);

    const char *pick = best_gw_if[0] ? best_gw_if : best_up_if;
    if (!pick[0]) return -1;
    if (get_iface_addr(pick, AF_INET, out_src, out_src_len) != 0) return -1;
    snprintf(out_iface, iface_cap, "%s", pick);
    return 0;
}

static int find_default_v6_iface(char *out_iface, size_t iface_cap, struct sockaddr_storage *out_src, socklen_t *out_src_len) {
    FILE *f = fopen("/proc/net/ipv6_route", "r");
    if (!f) return -1;

    char line[512];
    char best_if[IFNAMSIZ] = {0};
    unsigned long best_metric = ~0UL;

    while (fgets(line, sizeof(line), f)) {
        char dst[64], src[64], nh[64], iface[IFNAMSIZ];
        unsigned int dst_pref = 0, src_pref = 0;
        unsigned long metric = 0, refcnt = 0, use = 0, flags = 0;
        if (sscanf(line, "%63s %x %63s %x %63s %lx %lx %lx %lx %15s",
                   dst, &dst_pref, src, &src_pref, nh, &metric, &refcnt, &use, &flags, iface) != 10) {
            continue;
        }
        if (dst_pref != 0 || strcmp(dst, "00000000000000000000000000000000") != 0) continue;
        if (!(flags & 0x1UL)) continue; /* RTF_UP */
        if (net_is_virtual_iface(iface)) continue;

        struct sockaddr_storage tmp;
        socklen_t tmp_len = 0;
        if (get_iface_addr(iface, AF_INET6, &tmp, &tmp_len) != 0) continue;

        if (metric < best_metric) {
            best_metric = metric;
            snprintf(best_if, sizeof(best_if), "%s", iface);
        }
    }
    fclose(f);

    if (!best_if[0]) return -1;
    if (get_iface_addr(best_if, AF_INET6, out_src, out_src_len) != 0) return -1;
    snprintf(out_iface, iface_cap, "%s", best_if);
    return 0;
}

static int find_fallback_physical_iface(int family, char *out_iface, size_t iface_cap, struct sockaddr_storage *out_src, socklen_t *out_src_len) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas) return -1;

    int found = 0;
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != family) continue;
        if ((ifa->ifa_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING)) continue;
        if (ifa->ifa_flags & IFF_LOOPBACK) continue;
        if (net_is_virtual_iface(ifa->ifa_name)) continue;

        if (family == AF_INET) {
            struct sockaddr_in *in = (struct sockaddr_in *)ifa->ifa_addr;
            uint32_t h = ntohl(in->sin_addr.s_addr);
            if ((h >> 24) == 127u || (h >> 16) == 0xA9FEu || h == 0u) continue;
            memset(out_src, 0, sizeof(*out_src));
            memcpy(out_src, in, sizeof(*in));
            ((struct sockaddr_in *)out_src)->sin_port = 0;
            *out_src_len = sizeof(*in);
            snprintf(out_iface, iface_cap, "%s", ifa->ifa_name);
            found = 1;
            break;
        }
        if (family == AF_INET6) {
            struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&in6->sin6_addr)) continue;
            memset(out_src, 0, sizeof(*out_src));
            memcpy(out_src, in6, sizeof(*in6));
            ((struct sockaddr_in6 *)out_src)->sin6_port = 0;
            *out_src_len = sizeof(*in6);
            snprintf(out_iface, iface_cap, "%s", ifa->ifa_name);
            found = 1;
            break;
        }
    }

    freeifaddrs(ifas);
    return found ? 0 : -1;
}

int net_detect_physical_route(
    int family,
    const char *forced_iface,
    char *out_iface,
    size_t iface_cap,
    struct sockaddr_storage *out_src,
    socklen_t *out_src_len
) {
    if (!out_iface || iface_cap == 0 || !out_src || !out_src_len) return -1;
    out_iface[0] = '\0';

    if (forced_iface && forced_iface[0] &&
        (strcasecmp(forced_iface, "off") == 0 || strcasecmp(forced_iface, "none") == 0)) {
        return 1;
    }

    if (forced_iface && forced_iface[0] && strcasecmp(forced_iface, "auto") != 0) {
        if (get_iface_addr(forced_iface, family, out_src, out_src_len) == 0) {
            snprintf(out_iface, iface_cap, "%s", forced_iface);
            return 0;
        }
        return -1;
    }

    if (family == AF_INET && find_default_v4_iface(out_iface, iface_cap, out_src, out_src_len) == 0) {
        return 0;
    }
    if (family == AF_INET6 && find_default_v6_iface(out_iface, iface_cap, out_src, out_src_len) == 0) {
        return 0;
    }
    return find_fallback_physical_iface(family, out_iface, iface_cap, out_src, out_src_len);
}
