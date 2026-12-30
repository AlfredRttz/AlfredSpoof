#define _GNU_SOURCE
#include "config.h"
#include "nfq.h"
#include "packet_craft.h"
#include "relay.h"

#include <arpa/inet.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ALFREDSPOOF_VERSION "0.1.0"

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void print_usage(const char *prog) {
    printf(
        "Sni Spoofing Linux %s (alfredspoof) - Zero-dependency Linux NFQUEUE SNI Spoofing engine\n"
        "\n"
        "Modes:\n"
        "  nfq    System-wide transparent spoofing via NFQUEUE (default)\n"
        "  relay  Local TCP relay bridge (handshake ACK -> preseq decoy -> dup-ACK drop -> relay)\n"
        "\n"
        "Usage: %s [options]\n"
        "  --config <path>        Load KEY=VALUE or flat JSON config file\n"
        "  --mode <nfq|relay>     Operating mode (default: nfq)\n"
        "  --timing <MODE>        NFQ mode: hello | handshake | both (default: hello)\n"
        "  --listen <HOST:PORT>   Relay listen address (default: 127.0.0.1:40443)\n"
        "  --connect <HOST:PORT>  Relay target address (required in relay mode)\n"
        "  --interface <DEV>      Relay egress NIC: auto (bypass TUN) | off | <iface>\n"
        "  --ports <list>         NFQ destination TCP ports (default: 443,8443,2053,2083,2087,2096)\n"
        "  --queue <num>          NFQUEUE number (default: 220 nfq / 221 relay)\n"
        "  --mark <hex|dec>       SO_MARK anti-loop fwmark for decoys (default: 0x51500f)\n"
        "  --relay-mark <hex|dec> SO_MARK fwmark for relay outbound sockets (default: 0x51500e)\n"
        "  --bypass-mark <hex>    Post-NFQ mark to bypass sing-box/Throne auto_redirect (default: 0x2024, 0=off)\n"
        "  --tricks <list>        auto | preseq,badts,ttl,badseq,badack,badsum,badmd5\n"
        "  --sni <host[,host2]>   Fake decoy SNI or comma-separated pool (default: CDN pool)\n"
        "  --decoy-profile <P>    Decoy ClientHello: chrome (517B) | pq (ML-KEM) | compact\n"
        "  --ttl <1-64>           Low TTL/HopLimit for ttl trick (default: 6)\n"
        "  --seq-offset <int>     Sequence offset for badseq trick (default: -10000)\n"
        "  --ts-delta <uint>      Past TCP timestamp delta for badts/PAWS (default: 600000)\n"
        "  --ack-delta <uint>     ACK delta for badack trick (default: 66000)\n"
        "  --repeat <1-8>         Decoy rounds per spoof event (default: 1)\n"
        "  --match-len            Pad fake ClientHello to match real length (nfq hello mode)\n"
        "  --delay-ms <0-500>     Delay after 3-way ACK before injecting decoy (default: 1)\n"
        "  --ack-timeout <ms>     Dup-ACK wait timeout in relay mode (default: 2000)\n"
        "  --no-wait-ack          Relay immediately after injecting decoy\n"
        "  --strict-ack           Abort relay connection if dup-ACK times out\n"
        "  --max-conns <1-512>    Max concurrent relay connections (default: 512)\n"
        "  --exclude-sni <list>   Skip matching domains (nfq hello mode)\n"
        "  --only-sni <list>      Spoof only matching domains (nfq hello mode)\n"
        "  --nft                  Auto-install & remove isolated nftables table\n"
        "  --print-nft            Print the nftables ruleset for current mode and exit\n"
        "  --cleanup              Remove both alfredspoof & alfredspoof_relay tables\n"
        "  --cleanup-nfq          Remove only table inet alfredspoof\n"
        "  --cleanup-relay        Remove only table inet alfredspoof_relay\n"
        "  --verbose              Log each spoofed handshake / relay event\n"
        "  --version              Show version and exit\n"
        "  --help                 Show this help\n",
        ALFREDSPOOF_VERSION,
        prog
    );
}

static int find_portable_config(char *out, size_t out_cap) {
    char exe_path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (n > 0) {
        exe_path[n] = '\0';
        char *slash = strrchr(exe_path, '/');
        if (slash) {
            *slash = '\0';
            int w = snprintf(out, out_cap, "%s/config.json", exe_path);
            if (w > 0 && (size_t)w < out_cap && access(out, R_OK) == 0) {
                return 1;
            }
        }
    }
    if (access("config.json", R_OK) == 0) {
        int w = snprintf(out, out_cap, "config.json");
        if (w > 0 && (size_t)w < out_cap) return 1;
    }
    return 0;
}

static int path_has_bin(const char *name) {
    const char *path = getenv("PATH");
    if (!path || !path[0]) path = "/usr/local/sbin:/usr/local/bin:/usr/bin:/bin";
    char copy[1024];
    snprintf(copy, sizeof(copy), "%s", path);
    char *tok = strtok(copy, ":");
    while (tok) {
        char cand[PATH_MAX];
        int n = snprintf(cand, sizeof(cand), "%s/%s", tok, name);
        if (n > 0 && (size_t)n < sizeof(cand) && access(cand, X_OK) == 0) return 1;
        tok = strtok(NULL, ":");
    }
    return 0;
}

static int try_relaunch_elevated(int argc, char **argv) {
    char exe_path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (n <= 0) return -1;
    exe_path[n] = '\0';

    if (isatty(STDIN_FILENO)) {
        if (!path_has_bin("sudo")) return -1;
        fprintf(stderr, "[alfredspoof] requesting root privileges via sudo...\n");
        char **sargv = (char **)calloc((size_t)argc + 2, sizeof(char *));
        if (!sargv) return -1;
        sargv[0] = "sudo";
        sargv[1] = exe_path;
        for (int i = 1; i < argc; i++) sargv[i + 1] = argv[i];
        sargv[argc + 1] = NULL;
        execvp("sudo", sargv);
        free(sargv);
        return -1;
    }

    if (getenv("ALFREDSPOOF_IN_TERM")) return -1;

    /* Non-TTY launch (e.g. double-clicked in file manager): spawn a terminal running sudo. */
    const char *terms[][3] = {
        { "konsole",        "-e",    NULL },
        { "kitty",          "--",    NULL },
        { "alacritty",      "-e",    NULL },
        { "gnome-terminal", "--",    NULL },
        { "xfce4-terminal", "-x",    NULL },
        { "foot",           "--",    NULL },
        { "wezterm",        "start", "--" },
        { "tilix",          "-e",    NULL },
        { "terminator",     "-x",    NULL },
        { "lxterminal",     "-e",    NULL },
        { "mate-terminal",  "-x",    NULL },
        { "xterm",          "-e",    NULL },
    };

    const char *cmd =
        "ALFREDSPOOF_IN_TERM=1 sudo \"$1\"; "
        "rc=$?; "
        "if [ \"$rc\" -ne 0 ]; then "
        "  printf '\\n[alfredspoof] exited with code %s. Press Enter to close...' \"$rc\"; "
        "  read -r _; "
        "fi";

    for (size_t i = 0; i < sizeof(terms) / sizeof(terms[0]); i++) {
        if (!path_has_bin(terms[i][0])) continue;
        char *targv[12];
        int k = 0;
        targv[k++] = (char *)terms[i][0];
        targv[k++] = (char *)terms[i][1];
        if (terms[i][2]) targv[k++] = (char *)terms[i][2];
        targv[k++] = "sh";
        targv[k++] = "-c";
        targv[k++] = (char *)cmd;
        targv[k++] = "alfredspoof";
        targv[k++] = exe_path;
        targv[k++] = NULL;
        execvp(targv[0], targv);
    }

    if (path_has_bin("pkexec")) {
        char *pargv[] = { "pkexec", exe_path, NULL };
        execvp("pkexec", pargv);
    }
    return -1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    spoof_config_t cfg;
    config_init_defaults(&cfg);

    int saw_config = 0;
    int saw_mode = 0;
    int saw_connect = 0;
    int saw_nft = 0;
    int saw_print_nft = 0;
    int saw_info_or_cleanup = 0;
    int tricks_cli = 0;
    int queue_cli = 0;
    int tricks_cfg = 0;
    int queue_cfg = 0;

    /* Pre-scan flags so we know whether to auto-load portable config.json. */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 || strcmp(argv[i], "-c") == 0) saw_config = 1;
        else if (strcmp(argv[i], "--mode") == 0) saw_mode = 1;
        else if (strcmp(argv[i], "--connect") == 0) saw_connect = 1;
        else if (strcmp(argv[i], "--nft") == 0 || strcmp(argv[i], "-n") == 0) saw_nft = 1;
        else if (strcmp(argv[i], "--print-nft") == 0 || strcmp(argv[i], "-P") == 0) saw_print_nft = 1;
        else if (strcmp(argv[i], "--cleanup") == 0 || strcmp(argv[i], "-C") == 0 ||
                 strcmp(argv[i], "--cleanup-nfq") == 0 || strcmp(argv[i], "--cleanup-relay") == 0 ||
                 strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0 ||
                 strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            saw_info_or_cleanup = 1;
        }
    }

    char auto_cfg_path[PATH_MAX];
    int auto_loaded = 0;
    if (!saw_config && !saw_mode && !saw_connect && !saw_info_or_cleanup) {
        if (find_portable_config(auto_cfg_path, sizeof(auto_cfg_path))) {
            uint32_t old_tricks = cfg.tricks;
            uint16_t old_queue = cfg.queue_num;
            if (config_load_file(&cfg, auto_cfg_path) != 0) {
                fprintf(stderr, "error: failed to read %s\n", auto_cfg_path);
                return 1;
            }
            auto_loaded = 1;
            if (!saw_nft) cfg.auto_nft = 1;
            if (cfg.tricks != old_tricks || cfg.mode == MODE_RELAY) tricks_cfg = 1;
            if (cfg.queue_num != old_queue || cfg.mode == MODE_RELAY) queue_cfg = 1;
            fprintf(stderr, "[alfredspoof] auto-loaded %s (nft=auto)\n", auto_cfg_path);
        }
    }

    /* Explicit --config pass so CLI flags always override config file values. */
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 || strcmp(argv[i], "-c") == 0) {
            uint32_t old_tricks = cfg.tricks;
            uint16_t old_queue = cfg.queue_num;
            if (config_load_file(&cfg, argv[i + 1]) != 0) {
                fprintf(stderr, "error: failed to read config %s\n", argv[i + 1]);
                return 1;
            }
            if (cfg.tricks != old_tricks || cfg.mode == MODE_RELAY) tricks_cfg = 1;
            if (cfg.queue_num != old_queue || cfg.mode == MODE_RELAY) queue_cfg = 1;
        }
    }
    (void)auto_loaded;

    int do_cleanup = 0;
    int do_cleanup_nfq = 0;
    int do_cleanup_relay = 0;
    int do_print_nft = 0;

    enum {
        OPT_MODE = 1000,
        OPT_TIMING,
        OPT_LISTEN,
        OPT_CONNECT,
        OPT_INTERFACE,
        OPT_RELAY_MARK,
        OPT_BYPASS_MARK,
        OPT_DELAY_MS,
        OPT_ACK_TIMEOUT,
        OPT_NO_WAIT_ACK,
        OPT_STRICT_ACK,
        OPT_MAX_CONNS,
        OPT_DECOY_PROFILE,
        OPT_CLEANUP_NFQ,
        OPT_CLEANUP_RELAY,
    };

    static const struct option opts[] = {
        { "config",        required_argument, NULL, 'c' },
        { "mode",          required_argument, NULL, OPT_MODE },
        { "timing",        required_argument, NULL, OPT_TIMING },
        { "listen",        required_argument, NULL, OPT_LISTEN },
        { "connect",       required_argument, NULL, OPT_CONNECT },
        { "interface",     required_argument, NULL, OPT_INTERFACE },
        { "ports",         required_argument, NULL, 'p' },
        { "queue",         required_argument, NULL, 'q' },
        { "mark",          required_argument, NULL, 'm' },
        { "relay-mark",    required_argument, NULL, OPT_RELAY_MARK },
        { "bypass-mark",   required_argument, NULL, OPT_BYPASS_MARK },
        { "tricks",        required_argument, NULL, 't' },
        { "sni",           required_argument, NULL, 's' },
        { "decoy-profile", required_argument, NULL, OPT_DECOY_PROFILE },
        { "ttl",           required_argument, NULL, 'T' },
        { "seq-offset",    required_argument, NULL, 'S' },
        { "ts-delta",      required_argument, NULL, 'D' },
        { "ack-delta",     required_argument, NULL, 'A' },
        { "repeat",        required_argument, NULL, 'r' },
        { "match-len",     no_argument,       NULL, 'L' },
        { "delay-ms",      required_argument, NULL, OPT_DELAY_MS },
        { "ack-timeout",   required_argument, NULL, OPT_ACK_TIMEOUT },
        { "no-wait-ack",   no_argument,       NULL, OPT_NO_WAIT_ACK },
        { "strict-ack",    no_argument,       NULL, OPT_STRICT_ACK },
        { "max-conns",     required_argument, NULL, OPT_MAX_CONNS },
        { "exclude-sni",   required_argument, NULL, 'x' },
        { "only-sni",      required_argument, NULL, 'o' },
        { "nft",           no_argument,       NULL, 'n' },
        { "print-nft",     no_argument,       NULL, 'P' },
        { "cleanup",       no_argument,       NULL, 'C' },
        { "cleanup-nfq",   no_argument,       NULL, OPT_CLEANUP_NFQ },
        { "cleanup-relay", no_argument,       NULL, OPT_CLEANUP_RELAY },
        { "verbose",       no_argument,       NULL, 'v' },
        { "version",       no_argument,       NULL, 'V' },
        { "help",          no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };

    int ch;
    while ((ch = getopt_long(argc, argv, "c:p:q:m:t:s:T:r:nvVh", opts, NULL)) != -1) {
        switch (ch) {
            case 'c': break; /* already loaded */
            case OPT_MODE:
                if (config_parse_mode(optarg, &cfg.mode) != 0) {
                    fprintf(stderr, "error: invalid --mode %s (use nfq or relay)\n", optarg);
                    return 1;
                }
                break;
            case OPT_TIMING:
                if (config_parse_timing(optarg, &cfg.timing) != 0) {
                    fprintf(stderr, "error: invalid --timing %s (use hello, handshake, or both)\n", optarg);
                    return 1;
                }
                break;
            case OPT_LISTEN:
                if (config_parse_hostport(optarg, cfg.listen_host, sizeof(cfg.listen_host), &cfg.listen_port) != 0) {
                    fprintf(stderr, "error: invalid --listen %s (expected HOST:PORT)\n", optarg);
                    return 1;
                }
                break;
            case OPT_CONNECT:
                if (config_parse_hostport(optarg, cfg.connect_host, sizeof(cfg.connect_host), &cfg.connect_port) != 0) {
                    fprintf(stderr, "error: invalid --connect %s (expected HOST:PORT)\n", optarg);
                    return 1;
                }
                break;
            case OPT_INTERFACE:
                snprintf(cfg.interface, sizeof(cfg.interface), "%s", optarg);
                break;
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
                queue_cli = 1;
                break;
            }
            case 'm':
                cfg.fwmark = (uint32_t)strtoul(optarg, NULL, 0);
                break;
            case OPT_RELAY_MARK:
                cfg.relay_mark = (uint32_t)strtoul(optarg, NULL, 0);
                break;
            case OPT_BYPASS_MARK:
                cfg.bypass_mark = (uint32_t)strtoul(optarg, NULL, 0);
                break;
            case 't':
                if (config_parse_tricks(optarg, &cfg.tricks) != 0) {
                    fprintf(stderr, "error: invalid --tricks %s\n", optarg);
                    return 1;
                }
                tricks_cli = 1;
                break;
            case 's':
                snprintf(cfg.fake_sni, sizeof(cfg.fake_sni), "%s", optarg);
                break;
            case OPT_DECOY_PROFILE:
                if (config_parse_decoy_profile(optarg, &cfg.decoy_profile) != 0) {
                    fprintf(stderr, "error: invalid --decoy-profile %s (use chrome, pq, or compact)\n", optarg);
                    return 1;
                }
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
            case OPT_DELAY_MS: {
                int d = atoi(optarg);
                if (d < 0 || d > 500) { fprintf(stderr, "error: --delay-ms must be 0..500\n"); return 1; }
                cfg.delay_ms = d;
                break;
            }
            case OPT_ACK_TIMEOUT: {
                int t = atoi(optarg);
                if (t < 100 || t > 15000) { fprintf(stderr, "error: --ack-timeout must be 100..15000\n"); return 1; }
                cfg.ack_timeout_ms = t;
                break;
            }
            case OPT_NO_WAIT_ACK: cfg.wait_ack = 0; break;
            case OPT_STRICT_ACK: cfg.strict_ack = 1; break;
            case OPT_MAX_CONNS: {
                int m = atoi(optarg);
                if (m < 1 || m > 512) { fprintf(stderr, "error: --max-conns must be 1..512\n"); return 1; }
                cfg.max_conns = m;
                break;
            }
            case 'x': cfg.exclude_count = config_parse_domains(optarg, cfg.exclude_sni, MAX_DOMAINS); break;
            case 'o': cfg.only_count = config_parse_domains(optarg, cfg.only_sni, MAX_DOMAINS); break;
            case 'n': cfg.auto_nft = 1; break;
            case 'P': do_print_nft = 1; break;
            case 'C': do_cleanup = 1; break;
            case OPT_CLEANUP_NFQ: do_cleanup_nfq = 1; break;
            case OPT_CLEANUP_RELAY: do_cleanup_relay = 1; break;
            case 'v': cfg.verbose = 1; break;
            case 'V': printf("alfredspoof %s\n", ALFREDSPOOF_VERSION); return 0;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    if (cfg.mode == MODE_RELAY) {
        if (!tricks_cli && !tricks_cfg) cfg.tricks = TRICK_PRESEQ;
        if (!queue_cli && !queue_cfg) cfg.queue_num = 221;
    }

    if (do_cleanup) {
        (void)nft_cleanup_rules();
        return 0;
    }
    if (do_cleanup_nfq) {
        (void)nft_cleanup_table(NFT_TABLE_NFQ);
        return 0;
    }
    if (do_cleanup_relay) {
        (void)nft_cleanup_table(NFT_TABLE_RELAY);
        return 0;
    }

    if (do_print_nft) {
        char rules[4096];
        if (cfg.mode == MODE_RELAY) {
            int fam = AF_INET;
            char ip_str[INET6_ADDRSTRLEN];
            if (relay_resolve_connect_addr(&cfg, &fam, ip_str, sizeof(ip_str)) != 0) {
                fprintf(stderr, "error: relay --print-nft requires valid --connect <HOST:PORT>\n");
                return 1;
            }
            if (nft_format_relay_rules(&cfg, fam, ip_str, rules, sizeof(rules)) != 0) return 1;
        } else {
            if (nft_format_rules(&cfg, rules, sizeof(rules)) != 0) return 1;
        }
        fputs(rules, stdout);
        return 0;
    }

    if (geteuid() != 0 && !saw_info_or_cleanup && !saw_print_nft && (auto_loaded || cfg.auto_nft)) {
        (void)try_relaunch_elevated(argc, argv);
        fprintf(stderr, "error: root privileges (CAP_NET_ADMIN / CAP_NET_RAW) required. Run: sudo %s\n", argv[0]);
        return 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    char tricks_buf[128];
    config_format_tricks(cfg.tricks, tricks_buf, sizeof(tricks_buf));

    spoof_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    int rc = 0;

    if (cfg.mode == MODE_RELAY) {
        int fam = AF_INET;
        char ip_str[INET6_ADDRSTRLEN];
        if (relay_resolve_connect_addr(&cfg, &fam, ip_str, sizeof(ip_str)) != 0) {
            fprintf(stderr, "error: relay mode requires valid --connect <HOST:PORT> or CONNECT_IP\n");
            return 1;
        }
        if (cfg.auto_nft) {
            if (nft_install_relay_rules(&cfg, fam, ip_str) != 0) {
                fprintf(stderr, "error: failed to install nftables table 'inet " NFT_TABLE_RELAY "' (ensure nftables is installed and run with CAP_NET_ADMIN/root)\n");
                return 1;
            }
        }
        fprintf(stderr,
                "[alfredspoof] v%s relay running: listen=%s:%u -> connect=%s:%u queue=%u mark=0x%x relay_mark=0x%x bypass_mark=0x%x tricks=%s delay=%dms wait_ack=%d strict=%d nft=%s sni=%s\n",
                ALFREDSPOOF_VERSION,
                cfg.listen_host, (unsigned)cfg.listen_port,
                ip_str, (unsigned)cfg.connect_port,
                (unsigned)cfg.queue_num,
                cfg.fwmark, cfg.relay_mark, cfg.bypass_mark,
                tricks_buf,
                cfg.delay_ms, cfg.wait_ack, cfg.strict_ack,
                cfg.auto_nft ? "auto" : "manual",
                cfg.fake_sni[0] ? cfg.fake_sni : "auto-cdn");

        rc = relay_run(&cfg, &g_stop, &stats);

        if (cfg.auto_nft) (void)nft_cleanup_table(NFT_TABLE_RELAY);

        fprintf(stderr,
                "[alfredspoof] stopped: conns=%lu pkts=%lu spoofed=%lu injected=%lu fake_acked=%lu dropped_dupacks=%lu ack_timeouts=%lu rst_aborts=%lu errs=%lu\n",
                (unsigned long)stats.relay_conns,
                (unsigned long)stats.packets,
                (unsigned long)stats.spoofed,
                (unsigned long)stats.injected,
                (unsigned long)stats.fake_acked,
                (unsigned long)stats.dropped_dupacks,
                (unsigned long)stats.ack_timeouts,
                (unsigned long)stats.rst_aborts,
                (unsigned long)stats.inject_errors);
    } else {
        if (cfg.auto_nft) {
            if (nft_install_rules(&cfg) != 0) {
                fprintf(stderr, "error: failed to install nftables table 'inet " NFT_TABLE_NFQ "' (ensure nftables is installed and run with CAP_NET_ADMIN/root)\n");
                return 1;
            }
        }
        const char *timing_str = (cfg.timing == TIMING_HANDSHAKE) ? "handshake"
                               : (cfg.timing == TIMING_BOTH)      ? "both"
                                                                  : "hello";
        fprintf(stderr,
                "[alfredspoof] v%s running: mode=nfq timing=%s queue=%u mark=0x%x tricks=%s ttl=%u repeat=%d delay=%dms nft=%s sni=%s\n",
                ALFREDSPOOF_VERSION,
                timing_str,
                (unsigned)cfg.queue_num,
                cfg.fwmark,
                tricks_buf,
                (unsigned)cfg.ttl,
                cfg.repeat,
                cfg.delay_ms,
                cfg.auto_nft ? "auto" : "manual",
                cfg.fake_sni[0] ? cfg.fake_sni : "auto-cdn");

        rc = nfq_run_loop(&cfg, &g_stop, &stats);

        if (cfg.auto_nft) (void)nft_cleanup_table(NFT_TABLE_NFQ);

        fprintf(stderr,
                "[alfredspoof] stopped: pkts=%lu tls=%lu spoofed=%lu injected=%lu skip_mark=%lu skip_sni=%lu skip_flow=%lu errs=%lu\n",
                (unsigned long)stats.packets,
                (unsigned long)stats.tls_hellos,
                (unsigned long)stats.spoofed,
                (unsigned long)stats.injected,
                (unsigned long)stats.skipped_mark,
                (unsigned long)stats.skipped_sni,
                (unsigned long)stats.skipped_flow,
                (unsigned long)stats.inject_errors);
    }
    return rc == 0 ? 0 : 1;
}
