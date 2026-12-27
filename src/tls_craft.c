#define _GNU_SOURCE
#include "tls_craft.h"

#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const char *DEFAULT_SNIS[] = {
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "fonts.gstatic.com",
    "ajax.googleapis.com",
    "dl.google.com",
    "www.microsoft.com",
    "www.apple.com",
};

static const uint16_t GREASE_VALUES[] = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
};

void spoof_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t got = 0;
        while (got < len) {
            ssize_t r = read(fd, buf + got, len - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == len) return;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t seed = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20) ^ (uint64_t)getpid();
    for (size_t i = 0; i < len; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        buf[i] = (uint8_t)(seed & 0xFF);
    }
}

static uint16_t pick_grease(void) {
    uint8_t b = 0;
    spoof_random_bytes(&b, 1);
    return GREASE_VALUES[b % (sizeof(GREASE_VALUES) / sizeof(GREASE_VALUES[0]))];
}

const char *spoof_pick_default_sni(void) {
    uint8_t b = 0;
    spoof_random_bytes(&b, 1);
    return DEFAULT_SNIS[b % (sizeof(DEFAULT_SNIS) / sizeof(DEFAULT_SNIS[0]))];
}

int tls_parse_client_hello(const uint8_t *buf, size_t len, tls_hello_info_t *info) {
    if (!info) return 0;
    memset(info, 0, sizeof(*info));
    if (!buf || len < 44) return 0;
    if (buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01) return 0;

    info->is_client_hello = 1;

    size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
    size_t rec_end = 5 + rec_len;
    if (rec_end > len) rec_end = len;

    size_t hs_len = ((size_t)buf[6] << 16) | ((size_t)buf[7] << 8) | buf[8];
    size_t hs_end = 9 + hs_len;
    if (hs_end > rec_end) hs_end = rec_end;

    size_t off = 9 + 2 + 32;
    if (off + 1 > hs_end) return 1;
    uint8_t sid_len = buf[off++];
    if (off + sid_len + 2 > hs_end) return 1;
    off += sid_len;

    uint16_t cs_len = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
    off += 2;
    if (off + cs_len + 1 > hs_end) return 1;
    off += cs_len;

    uint8_t comp_len = buf[off++];
    if (off + comp_len + 2 > hs_end) return 1;
    off += comp_len;

    uint16_t ext_total = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
    off += 2;
    size_t ext_end = off + ext_total;
    if (ext_end > hs_end) ext_end = hs_end;

    while (off + 4 <= ext_end) {
        uint16_t etype = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
        uint16_t elen = (uint16_t)(((uint16_t)buf[off + 2] << 8) | buf[off + 3]);
        off += 4;
        if (off + elen > ext_end) break;

        if (etype == 0x0000 && elen >= 5) {
            uint16_t list_len = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
            size_t p = off + 2;
            size_t list_end = p + list_len;
            if (list_end > off + elen) list_end = off + elen;
            while (p + 3 <= list_end) {
                uint8_t name_type = buf[p++];
                uint16_t name_len = (uint16_t)(((uint16_t)buf[p] << 8) | buf[p + 1]);
                p += 2;
                if (p + name_len > list_end) break;
                if (name_type == 0x00 && name_len > 0) {
                    info->sni_offset = p;
                    info->sni_len = name_len;
                    size_t copy = name_len < 255 ? name_len : 255;
                    memcpy(info->sni_host, buf + p, copy);
                    info->sni_host[copy] = '\0';
                    return 1;
                }
                p += name_len;
            }
        }
        off += elen;
    }
    return 1;
}

static void put_u16(uint8_t *dst, size_t *pos, uint16_t v) {
    dst[(*pos)++] = (uint8_t)((v >> 8) & 0xFF);
    dst[(*pos)++] = (uint8_t)(v & 0xFF);
}

static size_t build_decoy_inner(const char *sni, uint8_t *out, size_t out_cap, size_t target_len, int full_browser) {
    if (!sni || !out || out_cap == 0) return 0;
    size_t slen = strlen(sni);
    if (slen == 0 || slen > 240) return 0;

    uint16_t grease_cs = pick_grease();
    uint16_t grease_ext = pick_grease();
    uint16_t grease_grp = pick_grease();

    uint8_t exts[512];
    size_t el = 0;

    if (full_browser) {
        put_u16(exts, &el, grease_ext);
        put_u16(exts, &el, 0);
    }

    uint16_t sni_list_len = (uint16_t)(1 + 2 + slen);
    uint16_t sni_ext_len = (uint16_t)(2 + sni_list_len);
    put_u16(exts, &el, 0x0000);
    put_u16(exts, &el, sni_ext_len);
    put_u16(exts, &el, sni_list_len);
    exts[el++] = 0x00;
    put_u16(exts, &el, (uint16_t)slen);
    memcpy(exts + el, sni, slen);
    el += slen;

    if (full_browser) {
        put_u16(exts, &el, 0x002b);
        put_u16(exts, &el, 7);
        exts[el++] = 6;
        put_u16(exts, &el, grease_grp);
        exts[el++] = 0x03; exts[el++] = 0x04;
        exts[el++] = 0x03; exts[el++] = 0x03;

        put_u16(exts, &el, 0x000a);
        put_u16(exts, &el, 10);
        put_u16(exts, &el, 8);
        put_u16(exts, &el, grease_grp);
        put_u16(exts, &el, 0x001d);
        put_u16(exts, &el, 0x0017);
        put_u16(exts, &el, 0x0018);

        put_u16(exts, &el, 0x000b);
        put_u16(exts, &el, 2);
        exts[el++] = 1;
        exts[el++] = 0;

        static const uint8_t sig_algs[] = {
            0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
            0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06,
        };
        put_u16(exts, &el, 0x000d);
        put_u16(exts, &el, (uint16_t)(2 + sizeof(sig_algs)));
        put_u16(exts, &el, (uint16_t)sizeof(sig_algs));
        memcpy(exts + el, sig_algs, sizeof(sig_algs));
        el += sizeof(sig_algs);

        put_u16(exts, &el, 0x002d);
        put_u16(exts, &el, 2);
        exts[el++] = 1;
        exts[el++] = 1;

        static const uint8_t alpn[] = {
            0x00, 0x0c, 0x02, 'h', '2',
            0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
        };
        put_u16(exts, &el, 0x0010);
        put_u16(exts, &el, (uint16_t)sizeof(alpn));
        memcpy(exts + el, alpn, sizeof(alpn));
        el += sizeof(alpn);

        /* extended_master_secret (0x0017), encrypt_then_mac (0x0016), session_ticket (0x0023) */
        put_u16(exts, &el, 0x0017);
        put_u16(exts, &el, 0);
        put_u16(exts, &el, 0x0016);
        put_u16(exts, &el, 0);
        put_u16(exts, &el, 0x0023);
        put_u16(exts, &el, 0);

        /* renegotiation_info (0xff01) */
        put_u16(exts, &el, 0xff01);
        put_u16(exts, &el, 1);
        exts[el++] = 0x00;

        /* key_share (0x0033): GREASE + X25519 (32 random bytes) */
        uint8_t ks[32];
        spoof_random_bytes(ks, sizeof(ks));
        put_u16(exts, &el, 0x0033);
        put_u16(exts, &el, (uint16_t)(2 + 5 + 36));
        put_u16(exts, &el, (uint16_t)(5 + 36));
        put_u16(exts, &el, grease_grp);
        put_u16(exts, &el, 1);
        exts[el++] = 0x00;
        put_u16(exts, &el, 0x001d);
        put_u16(exts, &el, 32);
        memcpy(exts + el, ks, sizeof(ks));
        el += sizeof(ks);
    }

    size_t sid_len = full_browser ? 32 : 0;
    uint16_t cs_bytes[8];
    size_t cs_count = 0;
    if (full_browser) {
        cs_bytes[cs_count++] = grease_cs;
        cs_bytes[cs_count++] = 0x1301;
        cs_bytes[cs_count++] = 0x1302;
        cs_bytes[cs_count++] = 0x1303;
        cs_bytes[cs_count++] = 0xc02f;
    } else {
        cs_bytes[cs_count++] = 0x1301;
    }
    size_t cs_len = cs_count * 2;

    size_t min_body = 2 + 32 + 1 + sid_len + 2 + cs_len + 2 + 2 + el;
    size_t min_total = 5 + 4 + min_body;
    size_t desired = target_len;
    if (desired == 0) {
        desired = (full_browser && 517 >= min_total + 4) ? 517 : min_total;
    }
    if (desired > out_cap || desired > 16384 || desired < min_total) return 0;

    int add_pad = 0;
    size_t pad_len = 0;
    if (desired >= min_total + 4) {
        add_pad = 1;
        pad_len = desired - (min_total + 4);
    } else if (desired != min_total) {
        return 0;
    }

    size_t final_ext_len = el + (add_pad ? (4 + pad_len) : 0);
    size_t hs_len = 2 + 32 + 1 + sid_len + 2 + cs_len + 2 + 2 + final_ext_len;
    size_t rec_len = 4 + hs_len;

    memset(out, 0, desired);
    size_t p = 0;
    out[p++] = 0x16;
    out[p++] = 0x03;
    out[p++] = 0x01;
    put_u16(out, &p, (uint16_t)rec_len);

    out[p++] = 0x01;
    out[p++] = (uint8_t)((hs_len >> 16) & 0xFF);
    out[p++] = (uint8_t)((hs_len >> 8) & 0xFF);
    out[p++] = (uint8_t)(hs_len & 0xFF);

    out[p++] = 0x03;
    out[p++] = 0x03;
    spoof_random_bytes(out + p, 32);
    p += 32;

    out[p++] = (uint8_t)sid_len;
    if (sid_len > 0) {
        spoof_random_bytes(out + p, sid_len);
        p += sid_len;
    }

    put_u16(out, &p, (uint16_t)cs_len);
    for (size_t i = 0; i < cs_count; i++) put_u16(out, &p, cs_bytes[i]);
    out[p++] = 0x01;
    out[p++] = 0x00;

    put_u16(out, &p, (uint16_t)final_ext_len);
    memcpy(out + p, exts, el);
    p += el;

    if (add_pad) {
        put_u16(out, &p, 0x0015);
        put_u16(out, &p, (uint16_t)pad_len);
        p += pad_len;
    }
    return p;
}

size_t tls_build_decoy_hello(const char *fake_sni, uint8_t *out, size_t out_cap, size_t target_len) {
    size_t n = build_decoy_inner(fake_sni, out, out_cap, target_len, 1);
    if (n > 0) return n;
    return build_decoy_inner(fake_sni, out, out_cap, target_len, 0);
}
