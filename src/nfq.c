#define _GNU_SOURCE
#include "nfq.h"
#include "tls_craft.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HS_CACHE_CAP 1024
#define HS_CACHE_TTL_MS 15000u
#define PENDING_CAP 512

typedef struct {
    int used;
    int family;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t sport;
    uint16_t dport;
    int state; /* 1=WAIT_SYNACK, 2=WAIT_ACK, 3=DONE */
    uint32_t syn_seq;
    uint32_t syn_ack_seq;
    uint64_t seen_ms;
} hs_entry_t;

typedef struct {
    int used;
    uint64_t send_at_ms;
    parsed_tcp_t orig;
    uint8_t decoy[2048];
    size_t decoy_len;
    char fake_sni[256];
    uint32_t tricks;
} pending_nfq_t;

uint64_t spoof_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int run_nft_stdin(const char *script) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(pfd[0], STDIN_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        char *const args[] = { "nft", "-f", "-", NULL };
        execvp("nft", args);
        _exit(127);
    }

    close(pfd[0]);
    size_t len = strlen(script);
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(pfd[1], script + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        sent += (size_t)w;
    }
    close(pfd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int format_port_expr(const spoof_config_t *cfg, char *port_expr, size_t cap) {
    if (cfg->port_count <= 0) return -1;
    if (cfg->port_count == 1) {
        return snprintf(port_expr, cap, "%d", cfg->ports[0]) > 0 ? 0 : -1;
    }
    size_t ppos = 0;
    if (cap < 4) return -1;
    port_expr[ppos++] = '{';
    port_expr[ppos++] = ' ';
    for (int i = 0; i < cfg->port_count; i++) {
        int n = snprintf(port_expr + ppos, cap - ppos, "%s%d", i ? ", " : "", cfg->ports[i]);
        if (n <= 0 || (size_t)n >= cap - ppos) return -1;
        ppos += (size_t)n;
    }
    return (snprintf(port_expr + ppos, cap - ppos, " }") > 0) ? 0 : -1;
}

int nft_format_rules(const spoof_config_t *cfg, char *buf, size_t buf_cap) {
    if (!cfg || !buf || buf_cap == 0) return -1;
    char port_expr[256];
    if (format_port_expr(cfg, port_expr, sizeof(port_expr)) != 0) return -1;

    int eff_timing = cfg->timing;
    if (eff_timing == TIMING_HANDSHAKE && (cfg->only_count > 0 || cfg->exclude_count > 0)) {
        eff_timing = TIMING_HELLO;
    }

    int n = 0;
    if (eff_timing == TIMING_HELLO) {
        n = snprintf(
            buf,
            buf_cap,
            "add table inet " NFT_TABLE_NFQ "\n"
            "flush table inet " NFT_TABLE_NFQ "\n"
            "add chain inet " NFT_TABLE_NFQ " output { type filter hook output priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_NFQ " output meta mark 0x%x accept\n"
            "add rule inet " NFT_TABLE_NFQ " output ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " output ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " output tcp dport %s ct state established tcp flags & (fin | syn | rst | psh) == psh queue num %u bypass\n",
            cfg->fwmark,
            port_expr,
            (unsigned)cfg->queue_num
        );
    } else if (eff_timing == TIMING_HANDSHAKE) {
        n = snprintf(
            buf,
            buf_cap,
            "add table inet " NFT_TABLE_NFQ "\n"
            "flush table inet " NFT_TABLE_NFQ "\n"
            "add chain inet " NFT_TABLE_NFQ " output { type filter hook output priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_NFQ " output meta mark 0x%x accept\n"
            "add rule inet " NFT_TABLE_NFQ " output ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " output ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " output tcp dport %s meta length <= 128 tcp flags & (fin | rst) == 0 queue num %u bypass\n"
            "add chain inet " NFT_TABLE_NFQ " input { type filter hook input priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_NFQ " input ip saddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " input ip6 saddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " input tcp sport %s meta length <= 128 tcp flags & (syn | ack) == (syn | ack) queue num %u bypass\n",
            cfg->fwmark,
            port_expr,
            (unsigned)cfg->queue_num,
            port_expr,
            (unsigned)cfg->queue_num
        );
    } else {
        /* TIMING_BOTH: intercept handshake (SYN/SYN-ACK/ACK) and ClientHello PSH fallback. */
        n = snprintf(
            buf,
            buf_cap,
            "add table inet " NFT_TABLE_NFQ "\n"
            "flush table inet " NFT_TABLE_NFQ "\n"
            "add chain inet " NFT_TABLE_NFQ " output { type filter hook output priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_NFQ " output meta mark 0x%x accept\n"
            "add rule inet " NFT_TABLE_NFQ " output ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " output ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " output tcp dport %s meta length <= 128 tcp flags & (fin | rst) == 0 queue num %u bypass\n"
            "add rule inet " NFT_TABLE_NFQ " output tcp dport %s meta length > 128 ct state established tcp flags & (fin | syn | rst | psh) == psh queue num %u bypass\n"
            "add chain inet " NFT_TABLE_NFQ " input { type filter hook input priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_NFQ " input ip saddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " input ip6 saddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept\n"
            "add rule inet " NFT_TABLE_NFQ " input tcp sport %s meta length <= 128 tcp flags & (syn | ack) == (syn | ack) queue num %u bypass\n",
            cfg->fwmark,
            port_expr,
            (unsigned)cfg->queue_num,
            port_expr,
            (unsigned)cfg->queue_num,
            port_expr,
            (unsigned)cfg->queue_num
        );
    }
    return (n > 0 && (size_t)n < buf_cap) ? 0 : -1;
}

int nft_format_relay_rules(
    const spoof_config_t *cfg,
    int connect_family,
    const char *connect_ip_str,
    char *buf,
    size_t buf_cap
) {
    if (!cfg || !connect_ip_str || !connect_ip_str[0] || !buf || buf_cap == 0) return -1;
    const char *fam = (connect_family == AF_INET6) ? "ip6" : "ip";
    int n = 0;
    if (cfg->bypass_mark != 0) {
        /*
         * Priority -160 (mangle - 10) runs strictly before sing-box/Throne auto_redirect
         * (mangle=-150, output_prematch=-149, nat output=-100).
         * CRITICAL: `meta mark set` and `ct mark set` MUST appear BEFORE `queue` in the
         * same rule because `NF_QUEUE` exits the nftables chain immediately and `nf_reinject`
         * skips any subsequent rules in this chain!
         */
        n = snprintf(
            buf,
            buf_cap,
            "add table inet " NFT_TABLE_RELAY "\n"
            "flush table inet " NFT_TABLE_RELAY "\n"
            "add chain inet " NFT_TABLE_RELAY " output { type route hook output priority -160; policy accept; }\n"
            "add rule inet " NFT_TABLE_RELAY " output meta mark 0x%x meta mark set 0x%x ct mark set 0x%x accept\n"
            "add rule inet " NFT_TABLE_RELAY " output meta mark 0x%x %s daddr %s tcp dport %u meta length <= 128 meta mark set 0x%x ct mark set 0x%x queue num %u bypass\n"
            "add rule inet " NFT_TABLE_RELAY " output meta mark 0x%x meta mark set 0x%x ct mark set 0x%x accept\n"
            "add chain inet " NFT_TABLE_RELAY " input { type filter hook input priority -160; policy accept; }\n"
            "add rule inet " NFT_TABLE_RELAY " input %s saddr %s tcp sport %u meta length <= 128 queue num %u bypass\n",
            cfg->fwmark,
            cfg->bypass_mark,
            cfg->bypass_mark,
            cfg->relay_mark,
            fam,
            connect_ip_str,
            (unsigned)cfg->connect_port,
            cfg->bypass_mark,
            cfg->bypass_mark,
            (unsigned)cfg->queue_num,
            cfg->relay_mark,
            cfg->bypass_mark,
            cfg->bypass_mark,
            fam,
            connect_ip_str,
            (unsigned)cfg->connect_port,
            (unsigned)cfg->queue_num
        );
    } else {
        n = snprintf(
            buf,
            buf_cap,
            "add table inet " NFT_TABLE_RELAY "\n"
            "flush table inet " NFT_TABLE_RELAY "\n"
            "add chain inet " NFT_TABLE_RELAY " output { type filter hook output priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_RELAY " output meta mark 0x%x accept\n"
            "add rule inet " NFT_TABLE_RELAY " output meta mark 0x%x %s daddr %s tcp dport %u meta length <= 128 queue num %u bypass\n"
            "add chain inet " NFT_TABLE_RELAY " input { type filter hook input priority mangle; policy accept; }\n"
            "add rule inet " NFT_TABLE_RELAY " input %s saddr %s tcp sport %u meta length <= 128 queue num %u bypass\n",
            cfg->fwmark,
            cfg->relay_mark,
            fam,
            connect_ip_str,
            (unsigned)cfg->connect_port,
            (unsigned)cfg->queue_num,
            fam,
            connect_ip_str,
            (unsigned)cfg->connect_port,
            (unsigned)cfg->queue_num
        );
    }
    return (n > 0 && (size_t)n < buf_cap) ? 0 : -1;
}

int nft_install_rules(const spoof_config_t *cfg) {
    char script[4096];
    if (nft_format_rules(cfg, script, sizeof(script)) != 0) return -1;
    return run_nft_stdin(script);
}

int nft_install_relay_rules(const spoof_config_t *cfg, int connect_family, const char *connect_ip_str) {
    char script[2048];
    if (nft_format_relay_rules(cfg, connect_family, connect_ip_str, script, sizeof(script)) != 0) return -1;
    return run_nft_stdin(script);
}

int nft_cleanup_table(const char *table_name) {
    if (!table_name || !table_name[0]) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char *const args[] = { "nft", "delete", "table", "inet", (char *)table_name, NULL };
        execvp("nft", args);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int nft_cleanup_rules(void) {
    int r1 = nft_cleanup_table(NFT_TABLE_NFQ);
    int r2 = nft_cleanup_table(NFT_TABLE_RELAY);
    return (r1 == 0 || r2 == 0) ? 0 : -1;
}

static size_t append_nla(uint8_t *buf, size_t offset, uint16_t type, const void *data, size_t data_len) {
    struct nlattr *nla = (struct nlattr *)(buf + offset);
    nla->nla_type = type;
    nla->nla_len = (uint16_t)(NLA_HDRLEN + data_len);
    if (data_len > 0 && data) {
        memcpy(buf + offset + NLA_HDRLEN, data, data_len);
    }
    size_t aligned = NLA_ALIGN(nla->nla_len);
    if (aligned > nla->nla_len) {
        memset(buf + offset + nla->nla_len, 0, aligned - nla->nla_len);
    }
    return offset + aligned;
}

static int nfq_send_config_bind(int fd, uint16_t queue_num, uint32_t *seq) {
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct nfgenmsg *nfg = (struct nfgenmsg *)(buf + NLMSG_HDRLEN);

    nlh->nlmsg_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG);
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = ++(*seq);

    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_num);

    struct nfqnl_msg_config_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.command = NFQNL_CFG_CMD_BIND;
    cmd.pf = 0;

    size_t off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(*nfg));
    off = append_nla(buf, off, NFQA_CFG_CMD, &cmd, sizeof(cmd));
    nlh->nlmsg_len = (uint32_t)off;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    return sendto(fd, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst)) == (ssize_t)off ? 0 : -1;
}

static int nfq_send_config_params(int fd, uint16_t queue_num, uint32_t copy_range, uint32_t *seq) {
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct nfgenmsg *nfg = (struct nfgenmsg *)(buf + NLMSG_HDRLEN);

    nlh->nlmsg_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG);
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = ++(*seq);

    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_num);

    struct nfqnl_msg_config_params params;
    params.copy_range = htonl(copy_range ? copy_range : 2048u);
    params.copy_mode = NFQNL_COPY_PACKET;

    uint32_t flags = htonl(NFQA_CFG_F_FAIL_OPEN);
    uint32_t mask = htonl(NFQA_CFG_F_FAIL_OPEN);

    size_t off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(*nfg));
    off = append_nla(buf, off, NFQA_CFG_PARAMS, &params, sizeof(params));
    off = append_nla(buf, off, NFQA_CFG_FLAGS, &flags, sizeof(flags));
    off = append_nla(buf, off, NFQA_CFG_MASK, &mask, sizeof(mask));
    nlh->nlmsg_len = (uint32_t)off;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    return sendto(fd, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst)) == (ssize_t)off ? 0 : -1;
}

int nfq_open_queue(uint16_t queue_num, uint32_t copy_range, uint32_t *seq) {
    int nfq_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (nfq_fd < 0) return -1;

    int rcvbuf = 8 * 1024 * 1024;
    (void)setsockopt(nfq_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(nfq_fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        close(nfq_fd);
        return -1;
    }

    if (nfq_send_config_bind(nfq_fd, queue_num, seq) != 0 ||
        nfq_send_config_params(nfq_fd, queue_num, copy_range, seq) != 0) {
        close(nfq_fd);
        return -1;
    }
    return nfq_fd;
}

void nfq_send_verdict_mark(
    int fd,
    uint16_t queue_num,
    uint32_t pkt_id_be,
    uint32_t verdict,
    uint32_t mark,
    uint32_t *seq
) {
    uint8_t buf[160];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct nfgenmsg *nfg = (struct nfgenmsg *)(buf + NLMSG_HDRLEN);

    nlh->nlmsg_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT);
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = ++(*seq);

    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_num);

    struct nfqnl_msg_verdict_hdr vh;
    vh.verdict = htonl(verdict);
    vh.id = pkt_id_be;

    size_t off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(*nfg));
    off = append_nla(buf, off, NFQA_VERDICT_HDR, &vh, sizeof(vh));
    if (mark != 0 && verdict == NF_ACCEPT) {
        uint32_t mark_be = htonl(mark);
        off = append_nla(buf, off, NFQA_MARK, &mark_be, sizeof(mark_be));
    }
    nlh->nlmsg_len = (uint32_t)off;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    (void)sendto(fd, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst));
}

void nfq_send_verdict(int fd, uint16_t queue_num, uint32_t pkt_id_be, uint32_t verdict, uint32_t *seq) {
    nfq_send_verdict_mark(fd, queue_num, pkt_id_be, verdict, 0, seq);
}

void nfq_parse_attrs(uint8_t *attr_ptr, size_t attr_rem, nfq_pkt_meta_t *out) {
    memset(out, 0, sizeof(*out));
    while (attr_rem >= NLA_HDRLEN) {
        struct nlattr *nla = (struct nlattr *)attr_ptr;
        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > attr_rem) break;
        uint16_t type = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
        uint8_t *val = attr_ptr + NLA_HDRLEN;
        size_t vlen = (size_t)nla->nla_len - NLA_HDRLEN;

        if (type == NFQA_PACKET_HDR && vlen >= sizeof(struct nfqnl_msg_packet_hdr)) {
            struct nfqnl_msg_packet_hdr *ph = (struct nfqnl_msg_packet_hdr *)val;
            out->pkt_id_be = ph->packet_id;
            out->hook = ph->hook;
            out->has_id = 1;
        } else if (type == NFQA_MARK && vlen >= sizeof(uint32_t)) {
            uint32_t m_be = 0;
            memcpy(&m_be, val, sizeof(m_be));
            out->pkt_mark = ntohl(m_be);
        } else if (type == NFQA_PAYLOAD) {
            out->payload = val;
            out->payload_len = vlen;
        }

        size_t astep = NLA_ALIGN(nla->nla_len);
        if (astep > attr_rem) break;
        attr_ptr += astep;
        attr_rem -= astep;
    }
}

uint32_t spoof_resolve_tricks(const spoof_config_t *cfg, const parsed_tcp_t *pkt) {
    uint32_t active_mask = cfg->tricks;
    if (active_mask & TRICK_AUTO) {
        if (cfg->mode == MODE_RELAY) {
            active_mask = TRICK_PRESEQ;
        } else {
            active_mask = TRICK_PRESEQ | TRICK_TTL;
            if (pkt && pkt->has_ts) active_mask |= TRICK_BADTS;
        }
    }
    return active_mask;
}

size_t spoof_inject_decoy(
    const spoof_config_t *cfg,
    raw_sender_t *rs,
    const parsed_tcp_t *pkt,
    const uint8_t *decoy,
    size_t decoy_len,
    const char *fake_sni,
    const char *real_sni,
    uint32_t active_mask,
    spoof_stats_t *stats
) {
    if (!cfg || !pkt || !decoy || decoy_len == 0) return 0;
    const uint32_t order[] = {
        TRICK_PRESEQ, TRICK_BADTS, TRICK_TTL, TRICK_BADSEQ, TRICK_BADACK, TRICK_BADSUM, TRICK_BADMD5
    };
    uint8_t raw_buf[4096];
    size_t injected_here = 0;

    for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        uint32_t bit = order[i];
        if (!(active_mask & bit)) continue;

        spoof_params_t sp;
        memset(&sp, 0, sizeof(sp));
        sp.trick = bit;
        sp.ttl = cfg->ttl;
        sp.seq_offset = cfg->seq_offset;
        sp.ts_delta = cfg->ts_delta;
        sp.ack_delta = cfg->ack_delta;

        size_t raw_len = craft_fake_tcp_packet(pkt, decoy, decoy_len, &sp, raw_buf, sizeof(raw_buf));
        if (raw_len == 0) continue;

        if (rs) {
            if (raw_sender_inject(rs, pkt, raw_buf, raw_len) == 0) {
                injected_here++;
                if (stats) stats->injected++;
                if (cfg->verbose) {
                    fprintf(stderr, "[alfredspoof] spoof sni=%s -> fake=%s trick=0x%x ttl=%u len=%zu\n",
                            real_sni ? real_sni : "(handshake)", fake_sni, bit, (unsigned)sp.ttl, raw_len);
                }
            } else {
                if (stats) stats->inject_errors++;
                if (cfg->verbose) {
                    fprintf(stderr, "[alfredspoof] inject error trick=0x%x len=%zu: %s\n",
                            bit, raw_len, strerror(errno));
                }
            }
        }
    }
    return injected_here;
}

void nfq_process_payload(
    const spoof_config_t *cfg,
    flow_cache_t *fc,
    raw_sender_t *rs,
    const uint8_t *payload,
    size_t payload_len,
    uint32_t pkt_mark,
    spoof_stats_t *stats
) {
    if (!cfg || !payload || payload_len == 0) return;
    if (stats) stats->packets++;

    if (cfg->fwmark != 0 && pkt_mark == cfg->fwmark) {
        if (stats) stats->skipped_mark++;
        return;
    }

    parsed_tcp_t pkt;
    if (parse_tcp_packet(payload, payload_len, &pkt) != 0) return;
    if (pkt.payload_len < 44 || pkt.payload[0] != 0x16) return;

    tls_hello_info_t info;
    if (!tls_parse_client_hello(pkt.payload, pkt.payload_len, &info) || !info.is_client_hello) return;
    if (stats) stats->tls_hellos++;

    if (!config_sni_allowed(cfg, info.sni_host)) {
        if (stats) stats->skipped_sni++;
        return;
    }

    if (fc && flow_cache_seen_or_add(fc, &pkt, time(NULL))) {
        if (stats) stats->skipped_flow++;
        return;
    }

    uint32_t active_mask = spoof_resolve_tricks(cfg, &pkt);
    int rounds = (cfg->repeat >= 1 && cfg->repeat <= 8) ? cfg->repeat : 1;
    uint8_t decoy_buf[4096];
    int spoofed_any = 0;

    for (int r = 0; r < rounds; r++) {
        char fake_sni[256];
        spoof_pick_sni(cfg->fake_sni, fake_sni, sizeof(fake_sni));
        size_t target_len = cfg->match_len ? pkt.payload_len : 0;
        size_t decoy_len = tls_build_decoy_hello_ex(
            fake_sni, cfg->decoy_profile, decoy_buf, sizeof(decoy_buf), target_len
        );
        if (decoy_len == 0) {
            decoy_len = tls_build_decoy_hello_ex(
                fake_sni, cfg->decoy_profile, decoy_buf, sizeof(decoy_buf), 0
            );
        }
        if (decoy_len == 0) continue;

        if (spoof_inject_decoy(cfg, rs, &pkt, decoy_buf, decoy_len, fake_sni, info.sni_host, active_mask, stats) > 0) {
            spoofed_any = 1;
        }
    }

    if (spoofed_any && stats) stats->spoofed++;
}

static hs_entry_t *hs_find_or_alloc(
    hs_entry_t *table,
    int family,
    const uint8_t src_ip[16],
    uint16_t sport,
    const uint8_t dst_ip[16],
    uint16_t dport,
    uint64_t now_ms,
    int create
) {
    size_t ip_len = (family == AF_INET) ? 4 : 16;
    hs_entry_t *free_slot = NULL;
    hs_entry_t *oldest = &table[0];

    for (int i = 0; i < HS_CACHE_CAP; i++) {
        hs_entry_t *e = &table[i];
        if (!e->used || (now_ms - e->seen_ms) > HS_CACHE_TTL_MS) {
            e->used = 0;
            if (!free_slot) free_slot = e;
            continue;
        }
        if (e->family == family && e->sport == sport && e->dport == dport &&
            memcmp(e->src_ip, src_ip, ip_len) == 0 &&
            memcmp(e->dst_ip, dst_ip, ip_len) == 0) {
            return e;
        }
        if (e->seen_ms < oldest->seen_ms) oldest = e;
    }

    if (!create) return NULL;
    hs_entry_t *dst = free_slot ? free_slot : oldest;
    memset(dst, 0, sizeof(*dst));
    dst->used = 1;
    dst->family = family;
    memcpy(dst->src_ip, src_ip, ip_len);
    memcpy(dst->dst_ip, dst_ip, ip_len);
    dst->sport = sport;
    dst->dport = dport;
    dst->seen_ms = now_ms;
    return dst;
}

static void pending_schedule(
    pending_nfq_t *pq,
    const parsed_tcp_t *orig,
    const uint8_t *decoy,
    size_t decoy_len,
    const char *fake_sni,
    uint32_t tricks,
    uint64_t send_at_ms
) {
    if (decoy_len > sizeof(pq[0].decoy)) return;
    for (int i = 0; i < PENDING_CAP; i++) {
        if (!pq[i].used) {
            pq[i].used = 1;
            pq[i].send_at_ms = send_at_ms;
            pq[i].orig = *orig;
            pq[i].orig.payload = NULL;
            pq[i].orig.payload_len = 0;
            memcpy(pq[i].decoy, decoy, decoy_len);
            pq[i].decoy_len = decoy_len;
            snprintf(pq[i].fake_sni, sizeof(pq[i].fake_sni), "%s", fake_sni);
            pq[i].tricks = tricks;
            return;
        }
    }
}

static int pending_flush(
    const spoof_config_t *cfg,
    raw_sender_t *rs,
    pending_nfq_t *pq,
    uint64_t now_ms,
    spoof_stats_t *stats
) {
    int next_wait = 200;
    int rounds = (cfg->repeat >= 1 && cfg->repeat <= 8) ? cfg->repeat : 1;

    for (int i = 0; i < PENDING_CAP; i++) {
        if (!pq[i].used) continue;
        if (now_ms >= pq[i].send_at_ms) {
            int spoofed_any = 0;
            for (int r = 0; r < rounds; r++) {
                if (spoof_inject_decoy(cfg, rs, &pq[i].orig, pq[i].decoy, pq[i].decoy_len,
                                       pq[i].fake_sni, "(handshake)", pq[i].tricks, stats) > 0) {
                    spoofed_any = 1;
                }
            }
            if (spoofed_any && stats) stats->spoofed++;
            pq[i].used = 0;
        } else {
            uint64_t rem = pq[i].send_at_ms - now_ms;
            if (rem < (uint64_t)next_wait) next_wait = (int)(rem ? rem : 1);
        }
    }
    return next_wait;
}

int nfq_run_loop(const spoof_config_t *cfg, volatile sig_atomic_t *stop_flag, spoof_stats_t *stats) {
    if (!cfg) return -1;

    int eff_timing = cfg->timing;
    if (eff_timing == TIMING_HANDSHAKE && (cfg->only_count > 0 || cfg->exclude_count > 0)) {
        fprintf(stderr, "[alfredspoof] warning: ONLY_SNI/EXCLUDE_SNI require TIMING=hello; falling back to hello\n");
        eff_timing = TIMING_HELLO;
    }

    raw_sender_t rs;
    if (raw_sender_open(&rs, cfg->fwmark) != 0) {
        fprintf(stderr, "error: failed to open raw socket (need CAP_NET_RAW / root): %s\n", strerror(errno));
        return -1;
    }

    uint32_t seq = 0;
    int nfq_fd = nfq_open_queue(cfg->queue_num, 2048u, &seq);
    if (nfq_fd < 0) {
        fprintf(stderr, "error: failed to configure NFQUEUE %u (need CAP_NET_ADMIN / root): %s\n",
                (unsigned)cfg->queue_num, strerror(errno));
        raw_sender_close(&rs);
        return -1;
    }

    flow_cache_t fc;
    flow_cache_init(&fc, 30);

    hs_entry_t *hs_table = NULL;
    pending_nfq_t *pq = NULL;
    if (eff_timing != TIMING_HELLO) {
        hs_table = (hs_entry_t *)calloc(HS_CACHE_CAP, sizeof(*hs_table));
        pq = (pending_nfq_t *)calloc(PENDING_CAP, sizeof(*pq));
        if (!hs_table || !pq) {
            free(hs_table);
            free(pq);
            close(nfq_fd);
            raw_sender_close(&rs);
            return -1;
        }
    }

    uint8_t recv_buf[65536];
    while (!stop_flag || !(*stop_flag)) {
        uint64_t now_ms = spoof_monotonic_ms();
        int timeout_ms = pq ? pending_flush(cfg, &rs, pq, now_ms, stats) : 250;

        struct pollfd pfd;
        pfd.fd = nfq_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0 || !(pfd.revents & POLLIN)) continue;

        ssize_t n = recv(nfq_fd, recv_buf, sizeof(recv_buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) continue;
            fprintf(stderr, "error: netlink recv failed: %s\n", strerror(errno));
            break;
        }
        if (n == 0) continue;

        now_ms = spoof_monotonic_ms();
        uint32_t remaining = (uint32_t)n;
        struct nlmsghdr *nlh = (struct nlmsghdr *)recv_buf;
        while (remaining >= NLMSG_HDRLEN &&
               nlh->nlmsg_len >= NLMSG_HDRLEN &&
               nlh->nlmsg_len <= remaining) {
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
                if (err->error != 0 && cfg->verbose) {
                    fprintf(stderr, "[alfredspoof] netlink err=%d\n", err->error);
                }
            } else if (nlh->nlmsg_type == (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET)) {
                size_t hdr_len = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct nfgenmsg));
                if (nlh->nlmsg_len >= hdr_len) {
                    nfq_pkt_meta_t meta;
                    nfq_parse_attrs((uint8_t *)nlh + hdr_len, nlh->nlmsg_len - hdr_len, &meta);

                    if (meta.has_id) {
                        int handled_hs = 0;
                        if (hs_table && meta.payload && meta.payload_len > 0) {
                            if (cfg->fwmark != 0 && meta.pkt_mark == cfg->fwmark) {
                                if (stats) stats->skipped_mark++;
                                handled_hs = 1;
                            } else {
                                parsed_tcp_t pkt;
                                if (parse_tcp_packet(meta.payload, meta.payload_len, &pkt) == 0 && pkt.payload_len == 0) {
                                    uint8_t syn = (uint8_t)(pkt.flags & 0x02);
                                    uint8_t ack = (uint8_t)(pkt.flags & 0x10);
                                    uint8_t fin_rst = (uint8_t)(pkt.flags & 0x05);
                                    if (meta.hook == NF_INET_LOCAL_OUT && syn && !ack && !fin_rst) {
                                        hs_entry_t *e = hs_find_or_alloc(
                                            hs_table, pkt.family, pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport, now_ms, 1
                                        );
                                        if (e) {
                                            e->syn_seq = pkt.seq;
                                            e->state = 1;
                                            e->seen_ms = now_ms;
                                        }
                                        handled_hs = 1;
                                    } else if (meta.hook == NF_INET_LOCAL_IN && syn && ack && !fin_rst) {
                                        hs_entry_t *e = hs_find_or_alloc(
                                            hs_table, pkt.family, pkt.dst_ip, pkt.dport, pkt.src_ip, pkt.sport, now_ms, 0
                                        );
                                        if (e && e->state == 1 && pkt.ack == (uint32_t)(e->syn_seq + 1u)) {
                                            e->syn_ack_seq = pkt.seq;
                                            e->state = 2;
                                            e->seen_ms = now_ms;
                                        }
                                        handled_hs = 1;
                                    } else if (meta.hook == NF_INET_LOCAL_OUT && ack && !syn && !fin_rst) {
                                        hs_entry_t *e = hs_find_or_alloc(
                                            hs_table, pkt.family, pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport, now_ms, 0
                                        );
                                        if (e && e->state == 2 &&
                                            pkt.seq == (uint32_t)(e->syn_seq + 1u) &&
                                            pkt.ack == (uint32_t)(e->syn_ack_seq + 1u)) {
                                            e->state = 3;
                                            e->seen_ms = now_ms;
                                            if (stats) stats->packets++;
                                            (void)flow_cache_seen_or_add(&fc, &pkt, time(NULL));

                                            char fake_sni[256];
                                            spoof_pick_sni(cfg->fake_sni, fake_sni, sizeof(fake_sni));
                                            uint8_t decoy_buf[2048];
                                            size_t dlen = tls_build_decoy_hello_ex(
                                                fake_sni, cfg->decoy_profile, decoy_buf, sizeof(decoy_buf), 0
                                            );
                                            if (dlen > 0) {
                                                uint32_t active = spoof_resolve_tricks(cfg, &pkt);
                                                uint64_t due = now_ms + (uint64_t)(cfg->delay_ms > 0 ? cfg->delay_ms : 0);
                                                pending_schedule(pq, &pkt, decoy_buf, dlen, fake_sni, active, due);
                                            }
                                            handled_hs = 1;
                                        }
                                    }
                                }
                            }
                        }

                        if (!handled_hs && eff_timing != TIMING_HANDSHAKE && meta.payload && meta.payload_len > 0) {
                            nfq_process_payload(cfg, &fc, &rs, meta.payload, meta.payload_len, meta.pkt_mark, stats);
                        }

                        /* Always fail-open NF_ACCEPT the original real packet untouched. */
                        nfq_send_verdict(nfq_fd, cfg->queue_num, meta.pkt_id_be, NF_ACCEPT, &seq);
                    }
                }
            }

            size_t step = NLMSG_ALIGN(nlh->nlmsg_len);
            if (step > remaining) break;
            nlh = (struct nlmsghdr *)((uint8_t *)nlh + step);
            remaining -= (uint32_t)step;
        }

        if (pq) (void)pending_flush(cfg, &rs, pq, spoof_monotonic_ms(), stats);
    }

    free(hs_table);
    free(pq);
    close(nfq_fd);
    raw_sender_close(&rs);
    return 0;
}
