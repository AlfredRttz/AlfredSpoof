#define _GNU_SOURCE
#include "tls_craft.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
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
    "assets.github.com",
    "static.cloudflareinsights.com",
};

static const uint16_t GREASE_VALUES[] = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
};

/* Thread-local xoshiro256** seeded once from kernel getrandom() / /dev/urandom:
 * eliminates repeated open/read/close syscalls on every handshake. */
static _Thread_local int g_rng_seeded = 0;
static _Thread_local uint64_t g_rng_s[4];

static uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static void rng_seed_once(void) {
    if (g_rng_seeded) return;
    int got_kernel = 0;
    ssize_t gr = getrandom(g_rng_s, sizeof(g_rng_s), GRND_NONBLOCK);
    if (gr == (ssize_t)sizeof(g_rng_s)) {
        got_kernel = 1;
    }
    if (!got_kernel) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            size_t got = 0;
            while (got < sizeof(g_rng_s)) {
                ssize_t r = read(fd, ((uint8_t *)g_rng_s) + got, sizeof(g_rng_s) - got);
                if (r <= 0) break;
                got += (size_t)r;
            }
            close(fd);
            if (got == sizeof(g_rng_s)) got_kernel = 1;
        }
    }
    if (!got_kernel) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t x = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 21) ^ ((uint64_t)getpid() << 32);
        for (int i = 0; i < 4; i++) {
            x += 0x9e3779b97f4a7c15ULL;
            uint64_t z = x;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
            g_rng_s[i] = z ^ (z >> 31);
        }
    }
    if ((g_rng_s[0] | g_rng_s[1] | g_rng_s[2] | g_rng_s[3]) == 0) {
        g_rng_s[0] = 0x51500f123456789aULL;
    }
    g_rng_seeded = 1;
}

static uint64_t rng_next_u64(void) {
    rng_seed_once();
    uint64_t result = rotl64(g_rng_s[1] * 5ULL, 7) * 9ULL;
    uint64_t t = g_rng_s[1] << 17;
    g_rng_s[2] ^= g_rng_s[0];
    g_rng_s[3] ^= g_rng_s[1];
    g_rng_s[1] ^= g_rng_s[2];
    g_rng_s[0] ^= g_rng_s[3];
    g_rng_s[2] ^= t;
    g_rng_s[3] = rotl64(g_rng_s[3], 45);
    return result;
}

void spoof_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return;
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t v = rng_next_u64();
        memcpy(buf + i, &v, 8);
        i += 8;
    }
    if (i < len) {
        uint64_t v = rng_next_u64();
        while (i < len) {
            buf[i++] = (uint8_t)(v & 0xFFu);
            v >>= 8;
        }
    }
}

static uint16_t pick_grease(void) {
    return GREASE_VALUES[rng_next_u64() % (sizeof(GREASE_VALUES) / sizeof(GREASE_VALUES[0]))];
}

const char *spoof_pick_default_sni(void) {
    return DEFAULT_SNIS[rng_next_u64() % (sizeof(DEFAULT_SNIS) / sizeof(DEFAULT_SNIS[0]))];
}

void spoof_pick_sni(const char *sni_spec, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!sni_spec || !sni_spec[0]) {
        snprintf(out, out_cap, "%s", spoof_pick_default_sni());
        return;
    }
    if (!strchr(sni_spec, ',')) {
        while (*sni_spec && isspace((unsigned char)*sni_spec)) sni_spec++;
        size_t n = strlen(sni_spec);
        while (n > 0 && isspace((unsigned char)sni_spec[n - 1])) n--;
        if (n == 0) {
            snprintf(out, out_cap, "%s", spoof_pick_default_sni());
            return;
        }
        if (n >= out_cap) n = out_cap - 1;
        memcpy(out, sni_spec, n);
        out[n] = '\0';
        return;
    }
    const char *starts[32];
    size_t lens[32];
    int count = 0;
    const char *p = sni_spec;
    while (*p && count < 32) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ',') p++;
        size_t len = (size_t)(p - st);
        while (len > 0 && isspace((unsigned char)st[len - 1])) len--;
        if (len > 0) {
            starts[count] = st;
            lens[count] = len;
            count++;
        }
    }
    if (count == 0) {
        snprintf(out, out_cap, "%s", spoof_pick_default_sni());
        return;
    }
    int pick = (int)(rng_next_u64() % (uint64_t)count);
    size_t n = lens[pick];
    if (n >= out_cap) n = out_cap - 1;
    memcpy(out, starts[pick], n);
    out[n] = '\0';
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

static size_t build_decoy_inner(
    const char *sni,
    int profile,
    uint8_t *out,
    size_t out_cap,
    size_t target_len
) {
    if (!sni || !out || out_cap == 0) return 0;
    size_t slen = strlen(sni);
    if (slen == 0 || slen > 240) return 0;

    int full_browser = (profile != DECOY_PROFILE_COMPACT);
    int use_pq = (profile == DECOY_PROFILE_PQ);

    uint16_t grease_cs = pick_grease();
    uint16_t grease_ext1 = pick_grease();
    uint16_t grease_ext2 = pick_grease();
    uint16_t grease_grp = pick_grease();
    uint16_t grease_ver = pick_grease();

    uint8_t exts[1900];
    size_t el = 0;

    if (full_browser) {
        put_u16(exts, &el, grease_ext1);
        put_u16(exts, &el, 0);
    }

    /* server_name (0x0000) */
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
        /* extended_master_secret (0x0017), renegotiation_info (0xff01), session_ticket (0x0023) */
        put_u16(exts, &el, 0x0017);
        put_u16(exts, &el, 0);
        put_u16(exts, &el, 0xff01);
        put_u16(exts, &el, 1);
        exts[el++] = 0x00;
        put_u16(exts, &el, 0x0023);
        put_u16(exts, &el, 0);

        /* status_request (0x0005) + signed_certificate_timestamp (0x0012) */
        put_u16(exts, &el, 0x0005);
        put_u16(exts, &el, 5);
        exts[el++] = 0x01;
        put_u16(exts, &el, 0);
        put_u16(exts, &el, 0);
        put_u16(exts, &el, 0x0012);
        put_u16(exts, &el, 0);

        /* supported_groups (0x000a): GREASE + X25519MLKEM768 (0x11ec) + X25519 + P-256 + P-384 */
        put_u16(exts, &el, 0x000a);
        put_u16(exts, &el, 12);
        put_u16(exts, &el, 10);
        put_u16(exts, &el, grease_grp);
        put_u16(exts, &el, 0x11ec);
        put_u16(exts, &el, 0x001d);
        put_u16(exts, &el, 0x0017);
        put_u16(exts, &el, 0x0018);

        /* ec_point_formats (0x000b) */
        put_u16(exts, &el, 0x000b);
        put_u16(exts, &el, 2);
        exts[el++] = 1;
        exts[el++] = 0;

        /* ALPN (0x0010): h2, http/1.1 */
        static const uint8_t alpn[] = {
            0x00, 0x0c, 0x02, 'h', '2',
            0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
        };
        put_u16(exts, &el, 0x0010);
        put_u16(exts, &el, (uint16_t)sizeof(alpn));
        memcpy(exts + el, alpn, sizeof(alpn));
        el += sizeof(alpn);

        /* signature_algorithms (0x000d) */
        static const uint8_t sig_algs[] = {
            0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
            0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01,
        };
        put_u16(exts, &el, 0x000d);
        put_u16(exts, &el, (uint16_t)(2 + sizeof(sig_algs)));
        put_u16(exts, &el, (uint16_t)sizeof(sig_algs));
        memcpy(exts + el, sig_algs, sizeof(sig_algs));
        el += sizeof(sig_algs);

        /* compress_certificate (0x001b: brotli) + application_settings (0x4469: h2) */
        put_u16(exts, &el, 0x001b);
        put_u16(exts, &el, 3);
        exts[el++] = 2;
        put_u16(exts, &el, 0x0002);
        put_u16(exts, &el, 0x4469);
        put_u16(exts, &el, 5);
        put_u16(exts, &el, 3);
        exts[el++] = 2;
        exts[el++] = 'h';
        exts[el++] = '2';

        /* supported_versions (0x002b): GREASE + TLS 1.3 + TLS 1.2 */
        put_u16(exts, &el, 0x002b);
        put_u16(exts, &el, 7);
        exts[el++] = 6;
        put_u16(exts, &el, grease_ver);
        exts[el++] = 0x03; exts[el++] = 0x04;
        exts[el++] = 0x03; exts[el++] = 0x03;

        /* psk_key_exchange_modes (0x002d) */
        put_u16(exts, &el, 0x002d);
        put_u16(exts, &el, 2);
        exts[el++] = 1;
        exts[el++] = 1;

        /* key_share (0x0033): GREASE + optional X25519MLKEM768 (1216B) + X25519 (32B) */
        uint8_t ks_x25519[32];
        spoof_random_bytes(ks_x25519, sizeof(ks_x25519));
        if (use_pq) {
            const uint16_t pq_len = 1216u;
            uint16_t list_len = (uint16_t)(5u + (4u + pq_len) + 36u);
            put_u16(exts, &el, 0x0033);
            put_u16(exts, &el, (uint16_t)(2u + list_len));
            put_u16(exts, &el, list_len);
            put_u16(exts, &el, grease_grp);
            put_u16(exts, &el, 1);
            exts[el++] = 0x00;
            put_u16(exts, &el, 0x11ec);
            put_u16(exts, &el, pq_len);
            spoof_random_bytes(exts + el, pq_len);
            el += pq_len;
            put_u16(exts, &el, 0x001d);
            put_u16(exts, &el, 32);
            memcpy(exts + el, ks_x25519, sizeof(ks_x25519));
            el += sizeof(ks_x25519);
        } else {
            put_u16(exts, &el, 0x0033);
            put_u16(exts, &el, (uint16_t)(2 + 5 + 36));
            put_u16(exts, &el, (uint16_t)(5 + 36));
            put_u16(exts, &el, grease_grp);
            put_u16(exts, &el, 1);
            exts[el++] = 0x00;
            put_u16(exts, &el, 0x001d);
            put_u16(exts, &el, 32);
            memcpy(exts + el, ks_x25519, sizeof(ks_x25519));
            el += sizeof(ks_x25519);
        }

        /* Trailing GREASE extension (Chrome 131+) */
        put_u16(exts, &el, grease_ext2);
        put_u16(exts, &el, 1);
        exts[el++] = 0x00;
    }

    size_t sid_len = full_browser ? 32 : 0;
    uint16_t cs_bytes[16];
    size_t cs_count = 0;
    if (full_browser) {
        cs_bytes[cs_count++] = grease_cs;
        cs_bytes[cs_count++] = 0x1301;
        cs_bytes[cs_count++] = 0x1302;
        cs_bytes[cs_count++] = 0x1303;
        cs_bytes[cs_count++] = 0xc02b;
        cs_bytes[cs_count++] = 0xc02f;
        cs_bytes[cs_count++] = 0xc02c;
        cs_bytes[cs_count++] = 0xc030;
        cs_bytes[cs_count++] = 0xcca9;
        cs_bytes[cs_count++] = 0xcca8;
        cs_bytes[cs_count++] = 0xc013;
        cs_bytes[cs_count++] = 0xc014;
    } else {
        cs_bytes[cs_count++] = 0x1301;
    }
    size_t cs_len = cs_count * 2;

    size_t min_body = 2 + 32 + 1 + sid_len + 2 + cs_len + 2 + 2 + el;
    size_t min_total = 5 + 4 + min_body;
    size_t desired = target_len;
    if (desired == 0) {
        if (profile == DECOY_PROFILE_CHROME && 517 >= min_total + 4) {
            desired = 517;
        } else {
            desired = min_total;
        }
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

size_t tls_build_decoy_hello_ex(
    const char *fake_sni,
    int profile,
    uint8_t *out,
    size_t out_cap,
    size_t target_len
) {
    size_t n = build_decoy_inner(fake_sni, profile, out, out_cap, target_len);
    if (n > 0) return n;
    if (profile != DECOY_PROFILE_CHROME) {
        n = build_decoy_inner(fake_sni, DECOY_PROFILE_CHROME, out, out_cap, target_len);
        if (n > 0) return n;
    }
    return build_decoy_inner(fake_sni, DECOY_PROFILE_COMPACT, out, out_cap, target_len);
}

size_t tls_build_decoy_hello(const char *fake_sni, uint8_t *out, size_t out_cap, size_t target_len) {
    return tls_build_decoy_hello_ex(fake_sni, DECOY_PROFILE_CHROME, out, out_cap, target_len);
}
