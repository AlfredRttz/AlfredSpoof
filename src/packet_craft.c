#define _GNU_SOURCE
#include "packet_craft.h"
#include "net_bypass.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFF);
    p[1] = (uint8_t)(v & 0xFF);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static uint32_t csum_add(uint32_t sum, const uint8_t *data, size_t len) {
    while (len >= 2) {
        sum += ((uint32_t)data[0] << 8) | data[1];
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += ((uint32_t)data[0] << 8);
    }
    return sum;
}

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

uint16_t inet_checksum(const void *data, size_t len) {
    return csum_fold(csum_add(0, (const uint8_t *)data, len));
}

static uint16_t tcp_checksum_v4(const uint8_t src[4], const uint8_t dst[4], const uint8_t *tcp, size_t tcp_len) {
    uint8_t pseudo[12];
    memcpy(pseudo, src, 4);
    memcpy(pseudo + 4, dst, 4);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_TCP;
    write_be16(pseudo + 10, (uint16_t)tcp_len);
    uint32_t sum = csum_add(0, pseudo, sizeof(pseudo));
    sum = csum_add(sum, tcp, tcp_len);
    return csum_fold(sum);
}

static uint16_t tcp_checksum_v6(const uint8_t src[16], const uint8_t dst[16], const uint8_t *tcp, size_t tcp_len) {
    uint8_t pseudo[40];
    memcpy(pseudo, src, 16);
    memcpy(pseudo + 16, dst, 16);
    write_be32(pseudo + 32, (uint32_t)tcp_len);
    pseudo[36] = 0;
    pseudo[37] = 0;
    pseudo[38] = 0;
    pseudo[39] = IPPROTO_TCP;
    uint32_t sum = csum_add(0, pseudo, sizeof(pseudo));
    sum = csum_add(sum, tcp, tcp_len);
    return csum_fold(sum);
}

int parse_tcp_packet(const uint8_t *pkt, size_t len, parsed_tcp_t *out) {
    if (!pkt || !out || len < 20) return -1;
    memset(out, 0, sizeof(*out));

    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    size_t l4_off = 0;
    size_t ip_total = 0;

    if (ver == 4) {
        size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > len) return -1;
        uint16_t total = read_be16(pkt + 2);
        if (total < ihl || total > len) total = (uint16_t)len;
        uint16_t frag = read_be16(pkt + 6);
        if ((frag & 0x1FFFu) != 0 || (frag & 0x2000u) != 0) return -1; /* skip IP fragments */
        if (pkt[9] != IPPROTO_TCP) return -1;
        out->family = AF_INET;
        out->orig_ip_id = read_be16(pkt + 4);
        out->orig_ttl = pkt[8];
        memcpy(out->src_ip, pkt + 12, 4);
        memcpy(out->dst_ip, pkt + 16, 4);
        l4_off = ihl;
        ip_total = total;
    } else if (ver == 6) {
        if (len < 40) return -1;
        uint16_t plen = read_be16(pkt + 4);
        size_t end = 40 + (size_t)plen;
        if (plen == 0 || end > len) end = len;
        uint8_t next = pkt[6];
        size_t off = 40;
        for (int hops = 0; hops < 6 && next != IPPROTO_TCP; hops++) {
            if (next == 0 || next == 43 || next == 60) {
                if (off + 2 > end) return -1;
                next = pkt[off];
                size_t ext_len = ((size_t)pkt[off + 1] + 1) * 8;
                if (off + ext_len > end) return -1;
                off += ext_len;
            } else {
                return -1; /* fragment or unsupported ext header */
            }
        }
        if (next != IPPROTO_TCP) return -1;
        out->family = AF_INET6;
        out->orig_ttl = pkt[7];
        memcpy(out->src_ip, pkt + 8, 16);
        memcpy(out->dst_ip, pkt + 24, 16);
        l4_off = off;
        ip_total = end;
    } else {
        return -1;
    }

    if (l4_off + 20 > ip_total) return -1;
    const uint8_t *tcp = pkt + l4_off;
    size_t thl = (size_t)(tcp[12] >> 4) * 4;
    if (thl < 20 || l4_off + thl > ip_total) return -1;

    out->sport = read_be16(tcp);
    out->dport = read_be16(tcp + 2);
    out->seq = read_be32(tcp + 4);
    out->ack = read_be32(tcp + 8);
    out->flags = tcp[13];
    out->window = read_be16(tcp + 14);

    /* Walk TCP options to extract RFC 7323 Timestamps (kind=8, len=10). */
    size_t op = 20;
    while (op < thl) {
        uint8_t kind = tcp[op];
        if (kind == 0) break;
        if (kind == 1) {
            op++;
            continue;
        }
        if (op + 1 >= thl) break;
        uint8_t olen = tcp[op + 1];
        if (olen < 2 || op + olen > thl) break;
        if (kind == 8 && olen == 10) {
            out->has_ts = 1;
            out->ts_val = read_be32(tcp + op + 2);
            out->ts_ecr = read_be32(tcp + op + 6);
            break;
        }
        op += olen;
    }

    out->payload = tcp + thl;
    out->payload_len = ip_total - (l4_off + thl);
    return 0;
}

size_t craft_fake_tcp_packet(
    const parsed_tcp_t *orig,
    const uint8_t *payload,
    size_t payload_len,
    const spoof_params_t *params,
    uint8_t *out,
    size_t out_cap
) {
    if (!orig || !payload || !params || !out) return 0;

    uint8_t opts[24];
    size_t opt_len = 0;

    if (params->trick == TRICK_BADTS) {
        if (!orig->has_ts) return 0;
        uint32_t delta = params->ts_delta ? params->ts_delta : 600000u;
        opts[opt_len++] = 1; /* NOP */
        opts[opt_len++] = 1; /* NOP */
        opts[opt_len++] = 8; /* Timestamp */
        opts[opt_len++] = 10;
        write_be32(opts + opt_len, orig->ts_val - delta);
        opt_len += 4;
        write_be32(opts + opt_len, orig->ts_ecr);
        opt_len += 4;
    } else if (orig->has_ts && params->trick != TRICK_BADMD5) {
        /* Preserve valid timestamps for ttl/badseq/badack/badsum so only the chosen trick differs. */
        opts[opt_len++] = 1;
        opts[opt_len++] = 1;
        opts[opt_len++] = 8;
        opts[opt_len++] = 10;
        write_be32(opts + opt_len, orig->ts_val);
        opt_len += 4;
        write_be32(opts + opt_len, orig->ts_ecr);
        opt_len += 4;
    } else if (params->trick == TRICK_BADMD5) {
        opts[opt_len++] = 1;  /* NOP */
        opts[opt_len++] = 1;  /* NOP */
        opts[opt_len++] = 19; /* TCP MD5 signature option */
        opts[opt_len++] = 18;
        memset(opts + opt_len, 0xA5, 16);
        opt_len += 16;
    }

    size_t ip_hdr_len = (orig->family == AF_INET) ? 20 : 40;
    size_t tcp_hdr_len = 20 + opt_len;
    size_t tcp_len = tcp_hdr_len + payload_len;
    size_t total_len = ip_hdr_len + tcp_len;
    if (total_len > out_cap || total_len > 65535) return 0;

    memset(out, 0, ip_hdr_len + tcp_hdr_len);

    uint32_t seq = orig->seq;
    uint32_t ack = orig->ack;
    uint8_t ttl = (orig->orig_ttl > 0) ? orig->orig_ttl : 64;

    if (params->trick == TRICK_TTL) {
        ttl = (params->ttl >= 1 && params->ttl <= 64) ? params->ttl : 6;
    } else if (params->trick == TRICK_PRESEQ) {
        /* Exact left-edge overlap: ends at RCV.NXT (orig->seq), discarded cleanly with dup ACK. */
        seq = orig->seq - (uint32_t)payload_len;
    } else if (params->trick == TRICK_BADSEQ) {
        int32_t off = (params->seq_offset != 0) ? params->seq_offset : -10000;
        seq = (uint32_t)((int64_t)seq + (int64_t)off);
    } else if (params->trick == TRICK_BADACK) {
        uint32_t ad = params->ack_delta ? params->ack_delta : 66000u;
        ack = orig->ack - ad;
    }

    uint8_t *tcp = out + ip_hdr_len;
    write_be16(tcp, orig->sport);
    write_be16(tcp + 2, orig->dport);
    write_be32(tcp + 4, seq);
    write_be32(tcp + 8, ack);
    tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4);
    tcp[13] = 0x18; /* PSH | ACK */
    write_be16(tcp + 14, orig->window ? orig->window : 502);
    if (opt_len > 0) memcpy(tcp + 20, opts, opt_len);
    memcpy(tcp + tcp_hdr_len, payload, payload_len);

    if (orig->family == AF_INET) {
        uint16_t fake_id = orig->orig_ip_id ? (uint16_t)(orig->orig_ip_id + 1u) : 0x1337u;
        out[0] = 0x45;
        write_be16(out + 2, (uint16_t)total_len);
        write_be16(out + 4, fake_id);
        out[6] = 0x40; /* DF */
        out[8] = ttl;
        out[9] = IPPROTO_TCP;
        memcpy(out + 12, orig->src_ip, 4);
        memcpy(out + 16, orig->dst_ip, 4);
        write_be16(out + 10, inet_checksum(out, 20));

        uint16_t tsum = tcp_checksum_v4(orig->src_ip, orig->dst_ip, tcp, tcp_len);
        if (params->trick == TRICK_BADSUM) tsum ^= 0xFFFFu;
        write_be16(tcp + 16, tsum);
    } else {
        out[0] = 0x60;
        write_be16(out + 4, (uint16_t)tcp_len);
        out[6] = IPPROTO_TCP;
        out[7] = ttl;
        memcpy(out + 8, orig->src_ip, 16);
        memcpy(out + 24, orig->dst_ip, 16);

        uint16_t tsum = tcp_checksum_v6(orig->src_ip, orig->dst_ip, tcp, tcp_len);
        if (params->trick == TRICK_BADSUM) tsum ^= 0xFFFFu;
        write_be16(tcp + 16, tsum);
    }

    return total_len;
}

int raw_sender_open(raw_sender_t *rs, uint32_t fwmark) {
    if (!rs) return -1;
    memset(rs, 0, sizeof(*rs));
    rs->fd4 = -1;
    rs->fd6 = -1;
    rs->fwmark = fwmark;

    rs->fd4 = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (rs->fd4 < 0) return -1;
    int one = 1;
    if (setsockopt(rs->fd4, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) != 0) {
        close(rs->fd4);
        rs->fd4 = -1;
        return -1;
    }
    if (fwmark != 0) {
        (void)setsockopt(rs->fd4, SOL_SOCKET, SO_MARK, &fwmark, sizeof(fwmark));
    }

    /* IPv6 raw socket is optional on IPv4-only hosts. */
    int fd6 = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd6 >= 0) {
#ifdef IPV6_HDRINCL
        (void)setsockopt(fd6, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one));
#endif
        if (fwmark != 0) {
            (void)setsockopt(fd6, SOL_SOCKET, SO_MARK, &fwmark, sizeof(fwmark));
        }
        rs->fd6 = fd6;
    }
    return 0;
}

int raw_sender_bind_device(raw_sender_t *rs, int family, const char *ifname) {
    if (!rs) return -1;
    const char *want = (ifname && ifname[0]) ? ifname : "";
    int fd = (family == AF_INET6) ? rs->fd6 : rs->fd4;
    char *cur = (family == AF_INET6) ? rs->bound_if6 : rs->bound_if4;
    if (fd < 0) return -1;
    if (strncmp(cur, want, 15) == 0) return 0;
    if (net_bind_device(fd, want) != 0) return -1;
    snprintf(cur, 16, "%s", want);
    return 0;
}

void raw_sender_close(raw_sender_t *rs) {
    if (!rs) return;
    if (rs->fd4 >= 0) close(rs->fd4);
    if (rs->fd6 >= 0) close(rs->fd6);
    rs->fd4 = -1;
    rs->fd6 = -1;
}

int raw_sender_inject(raw_sender_t *rs, const parsed_tcp_t *orig, const uint8_t *pkt, size_t pkt_len) {
    if (!rs || !orig || !pkt || pkt_len == 0) return -1;
    if (orig->family == AF_INET) {
        if (rs->fd4 < 0) return -1;
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_addr.s_addr, orig->dst_ip, 4);
        ssize_t sent = sendto(rs->fd4, pkt, pkt_len, 0, (struct sockaddr *)&dst, sizeof(dst));
        return (sent == (ssize_t)pkt_len) ? 0 : -1;
    }
    if (orig->family == AF_INET6) {
        if (rs->fd6 < 0) return -1;
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_port = 0; /* Linux IPPROTO_RAW IPv6 requires port 0 */
        memcpy(&dst6.sin6_addr, orig->dst_ip, 16);
        ssize_t sent = sendto(rs->fd6, pkt, pkt_len, 0, (struct sockaddr *)&dst6, sizeof(dst6));
        return (sent == (ssize_t)pkt_len) ? 0 : -1;
    }
    return -1;
}
