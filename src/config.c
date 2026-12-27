#define _GNU_SOURCE
#include "config.h"
#include "packet_craft.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void config_init_defaults(spoof_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->ports[0] = 443;
    cfg->ports[1] = 8443;
    cfg->ports[2] = 2053;
    cfg->ports[3] = 2083;
    cfg->ports[4] = 2087;
    cfg->ports[5] = 2096;
    cfg->port_count = 6;
    cfg->queue_num = 220;
    cfg->fwmark = 0x51500fu;
    cfg->tricks = TRICK_AUTO;
    cfg->ttl = 6;
    cfg->seq_offset = -10000;
    cfg->ts_delta = 600000u;
    cfg->ack_delta = 66000u;
    cfg->repeat = 1;
    cfg->match_len = 0;
    cfg->auto_nft = 0;
    cfg->verbose = 0;
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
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

int config_load_file(spoof_config_t *cfg, const char *path) {
    if (!cfg || !path) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *s = trim(line);
        if (s[0] == '\0' || s[0] == '#') continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = trim(s);
        char *v = trim(eq + 1);
        if (strcasecmp(k, "PORTS") == 0) {
            int n = config_parse_ports(v, cfg->ports, MAX_PORTS);
            if (n > 0) cfg->port_count = n;
        } else if (strcasecmp(k, "QUEUE") == 0) {
            int q = atoi(v);
            if (q >= 0 && q <= 65535) cfg->queue_num = (uint16_t)q;
        } else if (strcasecmp(k, "MARK") == 0) {
            cfg->fwmark = (uint32_t)strtoul(v, NULL, 0);
        } else if (strcasecmp(k, "SNI") == 0) {
            snprintf(cfg->fake_sni, sizeof(cfg->fake_sni), "%s", v);
        } else if (strcasecmp(k, "TRICKS") == 0) {
            (void)config_parse_tricks(v, &cfg->tricks);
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
    fclose(f);
    return 0;
}
