#define _GNU_SOURCE
#include "config.h"
#include "nfq.h"
#include "packet_craft.h"

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALFREDSPOOF_VERSION "1.0.0"

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void print_usage(const char *prog) {
    printf(
        "AlfredSpoof %s - Zero-dependency Linux NFQUEUE SNI Spoofing engine\n"
        "\n"
        "Usage: %s [options]\n"
        "  --config <path>        Load KEY=VALUE config file\n"
        "  --ports <list>         Destination TCP ports (default: 443,8443,2053,2083,2087,2096)\n"
        "  --queue <num>          NFQUEUE number (default: 220)\n"
        "  --mark <hex|dec>       SO_MARK anti-loop fwmark (default: 0x51500f)\n"
        "  --tricks <list>        auto | badts,ttl,badseq,badack,badsum,badmd5 (default: auto)\n"
        "  --sni <host>           Fake decoy SNI (default: random CDN pool)\n"
        "  --ttl <1-64>           Low TTL/HopLimit for ttl trick (default: 6)\n"
        "  --seq-offset <int>     Sequence offset for badseq trick (default: -10000)\n"
        "  --ts-delta <uint>      Past TCP timestamp delta for badts/PAWS (default: 600000)\n"
        "  --ack-delta <uint>     ACK delta for badack trick (default: 66000)\n"
        "  --repeat <1-8>         Decoy rounds per TLS ClientHello (default: 1)\n"
        "  --match-len            Pad fake ClientHello to match real length exactly\n"
        "  --exclude-sni <list>   Skip matching domains (comma-separated, suffix match)\n"
        "  --only-sni <list>      Spoof only matching domains (comma-separated)\n"
        "  --nft                  Auto-install & remove isolated nftables table (inet alfredspoof)\n"
        "  --print-nft            Print the nftables ruleset and exit\n"
        "  --cleanup              Remove table inet alfredspoof and exit\n"
        "  --verbose              Log each spoofed handshake\n"
        "  --version              Show version and exit\n"
        "  --help                 Show this help\n",
        ALFREDSPOOF_VERSION,
        prog
    );
}

int main(int argc, char **argv) {
    spoof_config_t cfg;
    config_init_defaults(&cfg);

    /* First pass: load --config so CLI flags always override config file values. */
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--config") == 0) {
            if (config_load_file(&cfg, argv[i + 1]) != 0) {
                fprintf(stderr, "error: failed to read config %s\n", argv[i + 1]);
                return 1;
            }
        }
    }

    int do_cleanup = 0;
    int do_print_nft = 0;

    static const struct option opts[] = {
        { "config",      required_argument, NULL, 'c' },
        { "ports",       required_argument, NULL, 'p' },
        { "queue",       required_argument, NULL, 'q' },
        { "mark",        required_argument, NULL, 'm' },
        { "tricks",      required_argument, NULL, 't' },
        { "sni",         required_argument, NULL, 's' },
        { "ttl",         required_argument, NULL, 'T' },
        { "seq-offset",  required_argument, NULL, 'S' },
        { "ts-delta",    required_argument, NULL, 'D' },
        { "ack-delta",   required_argument, NULL, 'A' },
        { "repeat",      required_argument, NULL, 'r' },
        { "match-len",   no_argument,       NULL, 'L' },
        { "exclude-sni", required_argument, NULL, 'x' },
        { "only-sni",    required_argument, NULL, 'o' },
        { "nft",         no_argument,       NULL, 'n' },
        { "print-nft",   no_argument,       NULL, 'P' },
        { "cleanup",     no_argument,       NULL, 'C' },
        { "verbose",     no_argument,       NULL, 'v' },
        { "version",     no_argument,       NULL, 'V' },
        { "help",        no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };

    int ch;
    while ((ch = getopt_long(argc, argv, "c:p:q:m:t:s:T:r:nvVh", opts, NULL)) != -1) {
        switch (ch) {
            case 'c': break; /* already loaded */
            case 'p': {
                int n = config_parse_ports(optarg, cfg.ports, MAX_PORTS);
                if (n <= 0) { fprintf(stderr, "error: invalid --ports %s\n", optarg); return 1; }
                cfg.port_count = n;
                break;
            }
            case 'q': {
                int q = atoi(optarg);
                if (q < 0 || q > 65535) { fprintf(stderr, "error: invalid --queue\n"); return 1; }
                cfg.queue_num = (uint16_t)q;
                break;
            }
            case 'm':
                cfg.fwmark = (uint32_t)strtoul(optarg, NULL, 0);
                break;
            case 't':
                if (config_parse_tricks(optarg, &cfg.tricks) != 0) {
                    fprintf(stderr, "error: invalid --tricks %s\n", optarg);
                    return 1;
                }
                break;
            case 's':
                snprintf(cfg.fake_sni, sizeof(cfg.fake_sni), "%s", optarg);
                break;
            case 'T': {
                int t = atoi(optarg);
                if (t < 1 || t > 64) { fprintf(stderr, "error: --ttl must be 1..64\n"); return 1; }
                cfg.ttl = (uint8_t)t;
                break;
            }
            case 'S':
                cfg.seq_offset = (int32_t)strtol(optarg, NULL, 10);
                break;
            case 'D':
                cfg.ts_delta = (uint32_t)strtoul(optarg, NULL, 10);
                break;
            case 'A':
                cfg.ack_delta = (uint32_t)strtoul(optarg, NULL, 10);
                break;
            case 'r': {
                int r = atoi(optarg);
                if (r < 1 || r > 8) { fprintf(stderr, "error: --repeat must be 1..8\n"); return 1; }
                cfg.repeat = r;
                break;
            }
            case 'L': cfg.match_len = 1; break;
            case 'x': cfg.exclude_count = config_parse_domains(optarg, cfg.exclude_sni, MAX_DOMAINS); break;
            case 'o': cfg.only_count = config_parse_domains(optarg, cfg.only_sni, MAX_DOMAINS); break;
            case 'n': cfg.auto_nft = 1; break;
            case 'P': do_print_nft = 1; break;
            case 'C': do_cleanup = 1; break;
            case 'v': cfg.verbose = 1; break;
            case 'V': printf("alfredspoof %s\n", ALFREDSPOOF_VERSION); return 0;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    if (do_cleanup) {
        (void)nft_cleanup_rules();
        return 0;
    }

    if (do_print_nft) {
        char rules[2048];
        if (nft_format_rules(&cfg, rules, sizeof(rules)) != 0) return 1;
        fputs(rules, stdout);
        return 0;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (cfg.auto_nft) {
        if (nft_install_rules(&cfg) != 0) {
            fprintf(stderr, "error: failed to install nftables table 'inet alfredspoof' (ensure nftables is installed and run with CAP_NET_ADMIN/root)\n");
            return 1;
        }
    }

    char tricks_buf[128];
    config_format_tricks(cfg.tricks, tricks_buf, sizeof(tricks_buf));
    fprintf(stderr, "[alfredspoof] v%s running: queue=%u mark=0x%x tricks=%s ttl=%u repeat=%d nft=%s sni=%s\n",
            ALFREDSPOOF_VERSION,
            (unsigned)cfg.queue_num,
            cfg.fwmark,
            tricks_buf,
            (unsigned)cfg.ttl,
            cfg.repeat,
            cfg.auto_nft ? "auto" : "manual",
            cfg.fake_sni[0] ? cfg.fake_sni : "auto-cdn");

    spoof_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    int rc = nfq_run_loop(&cfg, &g_stop, &stats);

    if (cfg.auto_nft) {
        (void)nft_cleanup_rules();
    }

    fprintf(stderr, "[alfredspoof] stopped: pkts=%lu tls=%lu spoofed=%lu injected=%lu skip_mark=%lu skip_sni=%lu skip_flow=%lu errs=%lu\n",
            (unsigned long)stats.packets,
            (unsigned long)stats.tls_hellos,
            (unsigned long)stats.spoofed,
            (unsigned long)stats.injected,
            (unsigned long)stats.skipped_mark,
            (unsigned long)stats.skipped_sni,
            (unsigned long)stats.skipped_flow,
            (unsigned long)stats.inject_errors);
    return rc == 0 ? 0 : 1;
}
