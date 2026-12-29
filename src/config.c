#define _GNU_SOURCE
#include "config.h"
#include "packet_craft.h"
#include "tls_craft.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void config_init_defaults(spoof_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = MODE_NFQ;
    cfg->timing = TIMING_HELLO;
    cfg->ports[0] = 443;
    cfg->ports[1] = 8443;
    cfg->ports[2] = 2053;
    cfg->ports[3] = 2083;
    cfg->ports[4] = 2087;
    cfg->ports[5] = 2096;
    cfg->port_count = 6;
    cfg->queue_num = 220;
    cfg->fwmark = 0x51500fu;
    cfg->relay_mark = 0x51500eu;
    cfg->bypass_mark = 0x2024u;
    cfg->tricks = TRICK_AUTO;
    cfg->ttl = 6;
    cfg->seq_offset = -10000;
    cfg->ts_delta = 600000u;
    cfg->ack_delta = 66000u;
    cfg->repeat = 1;
    cfg->match_len = 0;
    cfg->decoy_profile = DECOY_PROFILE_CHROME;
    cfg->delay_ms = 1;
    cfg->ack_timeout_ms = 2000;
    cfg->wait_ack = 1;
    cfg->strict_ack = 0;
    cfg->max_conns = 512;
    cfg->auto_nft = 0;
    cfg->verbose = 0;
    snprintf(cfg->listen_host, sizeof(cfg->listen_host), "127.0.0.1");
    cfg->listen_port = 40443;
    cfg->connect_port = 443;
    snprintf(cfg->interface, sizeof(cfg->interface), "auto");
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static char *strip_quotes(char *s) {
    s = trim(s);
    size_t n = strlen(s);
    if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') || (s[0] == '\'' && s[n - 1] == '\''))) {
        s[n - 1] = '\0';
        return s + 1;
    }
    return s;
}

int config_parse_mode(const char *s, int *out_mode) {
    if (!s || !out_mode) return -1;
    if (strcasecmp(s, "nfq") == 0 || strcasecmp(s, "transparent") == 0 || strcasecmp(s, "system") == 0) {
        *out_mode = MODE_NFQ;
        return 0;
    }
    if (strcasecmp(s, "relay") == 0 || strcasecmp(s, "bridge") == 0 || strcasecmp(s, "proxy") == 0) {
        *out_mode = MODE_RELAY;
        return 0;
    }
    return -1;
}

int config_parse_timing(const char *s, int *out_timing) {
    if (!s || !out_timing) return -1;
    if (strcasecmp(s, "hello") == 0 || strcasecmp(s, "clienthello") == 0) {
        *out_timing = TIMING_HELLO;
        return 0;
    }
    if (strcasecmp(s, "handshake") == 0 || strcasecmp(s, "ack") == 0) {
        *out_timing = TIMING_HANDSHAKE;
        return 0;
    }
    if (strcasecmp(s, "both") == 0) {
        *out_timing = TIMING_BOTH;
        return 0;
    }
    return -1;
}

int config_parse_decoy_profile(const char *s, int *out_profile) {
    if (!s || !out_profile) return -1;
    if (strcasecmp(s, "chrome") == 0 || strcasecmp(s, "default") == 0) {
        *out_profile = DECOY_PROFILE_CHROME;
        return 0;
    }
    if (strcasecmp(s, "pq") == 0 || strcasecmp(s, "mlkem") == 0 || strcasecmp(s, "chrome-pq") == 0) {
        *out_profile = DECOY_PROFILE_PQ;
        return 0;
    }
    if (strcasecmp(s, "compact") == 0 || strcasecmp(s, "small") == 0 || strcasecmp(s, "min") == 0) {
        *out_profile = DECOY_PROFILE_COMPACT;
        return 0;
    }
    return -1;
}

int config_parse_tricks(const char *s, uint32_t *out_mask) {
    if (!s || !out_mask) return -1;
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", s);
    uint32_t mask = 0;
    char *tok = strtok(buf, ",");
    while (tok) {
        char *t = trim(tok);
        if (strcasecmp(t, "auto") == 0) mask |= TRICK_AUTO;
        else if (strcasecmp(t, "preseq") == 0 || strcasecmp(t, "wrong_seq") == 0) mask |= TRICK_PRESEQ;
        else if (strcasecmp(t, "badts") == 0 || strcasecmp(t, "paws") == 0) mask |= TRICK_BADTS;
        else if (strcasecmp(t, "ttl") == 0) mask |= TRICK_TTL;
        else if (strcasecmp(t, "badseq") == 0) mask |= TRICK_BADSEQ;
        else if (strcasecmp(t, "badack") == 0) mask |= TRICK_BADACK;
        else if (strcasecmp(t, "badsum") == 0) mask |= TRICK_BADSUM;
        else if (strcasecmp(t, "badmd5") == 0) mask |= TRICK_BADMD5;
        else if (t[0] != '\0') return -1;
        tok = strtok(NULL, ",");
    }
    if (mask == 0) return -1;
    *out_mask = mask;
    return 0;
}

void config_format_tricks(uint32_t mask, char *buf, size_t buf_cap) {
    if (!buf || buf_cap == 0) return;
    buf[0] = '\0';
    const struct { uint32_t bit; const char *name; } map[] = {
        { TRICK_AUTO, "auto" },
        { TRICK_PRESEQ, "preseq" },
        { TRICK_BADTS, "badts" },
        { TRICK_TTL, "ttl" },
        { TRICK_BADSEQ, "badseq" },
        { TRICK_BADACK, "badack" },
        { TRICK_BADSUM, "badsum" },
        { TRICK_BADMD5, "badmd5" },
    };
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (mask & map[i].bit) {
            int n = snprintf(buf + pos, buf_cap - pos, "%s%s", pos ? "," : "", map[i].name);
            if (n > 0 && (size_t)n < buf_cap - pos) pos += (size_t)n;
        }
    }
}

int config_parse_ports(const char *s, int *ports, int max_ports) {
    if (!s || !ports || max_ports <= 0) return -1;
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", s);
    int count = 0;
    char *tok = strtok(buf, ",");
    while (tok && count < max_ports) {
        char *t = trim(tok);
        if (t[0] != '\0') {
            int p = atoi(t);
            if (p < 1 || p > 65535) return -1;
            ports[count++] = p;
        }
        tok = strtok(NULL, ",");
    }
    return count > 0 ? count : -1;
}

int config_parse_domains(const char *s, char out[MAX_DOMAINS][128], int max_items) {
    if (!s || !out || max_items <= 0) return 0;
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", s);
    int count = 0;
    char *tok = strtok(buf, ",");
    while (tok && count < max_items) {
        char *t = trim(tok);
        if (t[0] == '*' && t[1] == '.') t += 2;
        if (t[0] != '\0') {
            snprintf(out[count], 128, "%s", t);
            count++;
        }
        tok = strtok(NULL, ",");
    }
    return count;
}

int config_parse_hostport(const char *s, char *host, size_t host_cap, uint16_t *port) {
    if (!s || !host || host_cap == 0 || !port) return -1;
    const char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;

    const char *hstart = p;
    const char *hend = NULL;
    const char *port_str = NULL;

    if (*p == '[') {
        hstart = p + 1;
        const char *rb = strchr(hstart, ']');
        if (!rb || rb[1] != ':') return -1;
        hend = rb;
        port_str = rb + 2;
    } else {
        const char *colon = strrchr(p, ':');
        if (!colon) return -1;
        hend = colon;
        port_str = colon + 1;
    }

    size_t hlen = (size_t)(hend - hstart);
    if (hlen == 0 || hlen >= host_cap) return -1;

    char *endptr = NULL;
    long pv = strtol(port_str, &endptr, 10);
    if (!port_str[0] || (endptr && *endptr != '\0' && !isspace((unsigned char)*endptr))) return -1;
    if (pv < 1 || pv > 65535) return -1;

    memcpy(host, hstart, hlen);
    host[hlen] = '\0';
    *port = (uint16_t)pv;
    return 0;
}

static int domain_matches(const char *host, const char *pattern) {
    if (!host || !pattern || !host[0] || !pattern[0]) return 0;
    size_t hlen = strlen(host);
    size_t plen = strlen(pattern);
    if (hlen == plen && strcasecmp(host, pattern) == 0) return 1;
    if (hlen > plen + 1 && host[hlen - plen - 1] == '.' && strcasecmp(host + (hlen - plen), pattern) == 0) {
        return 1;
    }
    return 0;
}

int config_sni_allowed(const spoof_config_t *cfg, const char *sni) {
    if (!cfg || !sni || !sni[0]) return 0;
    for (int i = 0; i < cfg->exclude_count; i++) {
        if (domain_matches(sni, cfg->exclude_sni[i])) return 0;
    }
    if (cfg->only_count > 0) {
        for (int i = 0; i < cfg->only_count; i++) {
            if (domain_matches(sni, cfg->only_sni[i])) return 1;
        }
        return 0;
    }
    return 1;
}

static void apply_kv(
    spoof_config_t *cfg,
    const char *k,
    const char *v,
    int *mode_set,
    int *tricks_set,
    int *queue_set,
    int *saw_relay_key
) {
    if (strcasecmp(k, "MODE") == 0) {
        if (config_parse_mode(v, &cfg->mode) == 0) *mode_set = 1;
    } else if (strcasecmp(k, "TIMING") == 0) {
        (void)config_parse_timing(v, &cfg->timing);
    } else if (strcasecmp(k, "PORTS") == 0) {
        int n = config_parse_ports(v, cfg->ports, MAX_PORTS);
        if (n > 0) cfg->port_count = n;
    } else if (strcasecmp(k, "QUEUE") == 0) {
        int q = atoi(v);
        if (q >= 0 && q <= 65535) {
            cfg->queue_num = (uint16_t)q;
            *queue_set = 1;
        }
    } else if (strcasecmp(k, "MARK") == 0) {
        cfg->fwmark = (uint32_t)strtoul(v, NULL, 0);
    } else if (strcasecmp(k, "RELAY_MARK") == 0) {
        cfg->relay_mark = (uint32_t)strtoul(v, NULL, 0);
    } else if (strcasecmp(k, "BYPASS_MARK") == 0) {
        cfg->bypass_mark = (uint32_t)strtoul(v, NULL, 0);
    } else if (strcasecmp(k, "SNI") == 0 || strcasecmp(k, "FAKE_SNI") == 0) {
        snprintf(cfg->fake_sni, sizeof(cfg->fake_sni), "%s", v);
    } else if (strcasecmp(k, "TRICKS") == 0 || strcasecmp(k, "BYPASS_METHOD") == 0) {
        if (config_parse_tricks(v, &cfg->tricks) == 0) *tricks_set = 1;
    } else if (strcasecmp(k, "TTL") == 0) {
        int t = atoi(v);
        if (t >= 1 && t <= 64) cfg->ttl = (uint8_t)t;
    } else if (strcasecmp(k, "SEQ_OFFSET") == 0) {
        cfg->seq_offset = (int32_t)strtol(v, NULL, 10);
    } else if (strcasecmp(k, "TS_DELTA") == 0) {
        cfg->ts_delta = (uint32_t)strtoul(v, NULL, 10);
    } else if (strcasecmp(k, "ACK_DELTA") == 0) {
        cfg->ack_delta = (uint32_t)strtoul(v, NULL, 10);
    } else if (strcasecmp(k, "REPEAT") == 0) {
        int r = atoi(v);
        if (r >= 1 && r <= 8) cfg->repeat = r;
    } else if (strcasecmp(k, "MATCH_LEN") == 0) {
        cfg->match_len = atoi(v) ? 1 : 0;
    } else if (strcasecmp(k, "DECOY_PROFILE") == 0) {
        (void)config_parse_decoy_profile(v, &cfg->decoy_profile);
    } else if (strcasecmp(k, "DELAY_MS") == 0) {
        int d = atoi(v);
        if (d >= 0 && d <= 500) cfg->delay_ms = d;
    } else if (strcasecmp(k, "ACK_TIMEOUT_MS") == 0) {
        int t = atoi(v);
        if (t >= 100 && t <= 15000) cfg->ack_timeout_ms = t;
    } else if (strcasecmp(k, "WAIT_ACK") == 0) {
        cfg->wait_ack = atoi(v) ? 1 : 0;
    } else if (strcasecmp(k, "STRICT_ACK") == 0) {
        cfg->strict_ack = atoi(v) ? 1 : 0;
    } else if (strcasecmp(k, "MAX_CONNS") == 0) {
        int m = atoi(v);
        if (m >= 1 && m <= 512) cfg->max_conns = m;
    } else if (strcasecmp(k, "LISTEN_HOST") == 0) {
        snprintf(cfg->listen_host, sizeof(cfg->listen_host), "%s", v);
        *saw_relay_key = 1;
    } else if (strcasecmp(k, "LISTEN_PORT") == 0) {
        int p = atoi(v);
        if (p >= 1 && p <= 65535) cfg->listen_port = (uint16_t)p;
        *saw_relay_key = 1;
    } else if (strcasecmp(k, "CONNECT_IP") == 0 || strcasecmp(k, "CONNECT_HOST") == 0) {
        snprintf(cfg->connect_host, sizeof(cfg->connect_host), "%s", v);
        *saw_relay_key = 1;
    } else if (strcasecmp(k, "CONNECT_PORT") == 0) {
        int p = atoi(v);
        if (p >= 1 && p <= 65535) cfg->connect_port = (uint16_t)p;
        *saw_relay_key = 1;
    } else if (strcasecmp(k, "LISTEN") == 0) {
        (void)config_parse_hostport(v, cfg->listen_host, sizeof(cfg->listen_host), &cfg->listen_port);
        *saw_relay_key = 1;
    } else if (strcasecmp(k, "CONNECT") == 0) {
        (void)config_parse_hostport(v, cfg->connect_host, sizeof(cfg->connect_host), &cfg->connect_port);
        *saw_relay_key = 1;
    } else if (strcasecmp(k, "INTERFACE") == 0 || strcasecmp(k, "BIND_IFACE") == 0) {
        snprintf(cfg->interface, sizeof(cfg->interface), "%s", v);
    } else if (strcasecmp(k, "AUTO_NFT") == 0) {
        cfg->auto_nft = atoi(v) ? 1 : 0;
    } else if (strcasecmp(k, "VERBOSE") == 0) {
        cfg->verbose = atoi(v) ? 1 : 0;
    } else if (strcasecmp(k, "EXCLUDE_SNI") == 0) {
        cfg->exclude_count = config_parse_domains(v, cfg->exclude_sni, MAX_DOMAINS);
    } else if (strcasecmp(k, "ONLY_SNI") == 0) {
        cfg->only_count = config_parse_domains(v, cfg->only_sni, MAX_DOMAINS);
    }
}

static int parse_flat_json(
    spoof_config_t *cfg,
    char *buf,
    int *mode_set,
    int *tricks_set,
    int *queue_set,
    int *saw_relay_key
) {
    char *p = buf;
    while (*p && *p != '{') p++;
    if (*p != '{') return -1;
    p++;

    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (*p == '}' || *p == '\0') break;
        if (*p != '"') return -1;
        p++;
        char *kstart = p;
        while (*p && *p != '"') p++;
        if (*p != '"') return -1;
        *p++ = '\0';

        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != ':') return -1;
        p++;
        while (*p && isspace((unsigned char)*p)) p++;

        char val[512];
        size_t vlen = 0;
        if (*p == '"') {
            p++;
            while (*p && *p != '"' && vlen + 1 < sizeof(val)) {
                if (*p == '\\' && p[1]) p++;
                val[vlen++] = *p++;
            }
            if (*p != '"') return -1;
            p++;
            val[vlen] = '\0';
        } else {
            while (*p && *p != ',' && *p != '}' && !isspace((unsigned char)*p) && vlen + 1 < sizeof(val)) {
                val[vlen++] = *p++;
            }
            val[vlen] = '\0';
            if (strcasecmp(val, "true") == 0) snprintf(val, sizeof(val), "1");
            else if (strcasecmp(val, "false") == 0) snprintf(val, sizeof(val), "0");
        }

        apply_kv(cfg, kstart, val, mode_set, tricks_set, queue_set, saw_relay_key);
    }
    return 0;
}

int config_load_file(spoof_config_t *cfg, const char *path) {
    if (!cfg || !path) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char whole[16384];
    size_t got = fread(whole, 1, sizeof(whole) - 1, f);
    fclose(f);
    whole[got] = '\0';

    int mode_set = 0;
    int tricks_set = 0;
    int queue_set = 0;
    int saw_relay_key = 0;

    char *first = whole;
    while (*first && isspace((unsigned char)*first)) first++;
    if (*first == '{') {
        if (parse_flat_json(cfg, first, &mode_set, &tricks_set, &queue_set, &saw_relay_key) != 0) {
            return -1;
        }
    } else {
        char *line = whole;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            char *s = trim(line);
            if (s[0] != '\0' && s[0] != '#') {
                char *eq = strchr(s, '=');
                if (eq) {
                    *eq = '\0';
                    char *k = trim(s);
                    char *v = strip_quotes(eq + 1);
                    apply_kv(cfg, k, v, &mode_set, &tricks_set, &queue_set, &saw_relay_key);
                }
            }
            line = nl ? (nl + 1) : NULL;
        }
    }

    if (!mode_set && saw_relay_key) {
        cfg->mode = MODE_RELAY;
    }
    if (cfg->mode == MODE_RELAY) {
        if (!tricks_set) cfg->tricks = TRICK_PRESEQ;
        if (!queue_set) cfg->queue_num = 221;
    }
    return 0;
}
