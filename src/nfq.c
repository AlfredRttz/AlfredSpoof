#define _GNU_SOURCE
#include "nfq.h"
#include "tls_craft.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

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

int nft_format_rules(const spoof_config_t *cfg, char *buf, size_t buf_cap) {
    if (!cfg || !buf || buf_cap == 0) return -1;
    char port_expr[256];
    size_t ppos = 0;
    if (cfg->port_count == 1) {
        snprintf(port_expr, sizeof(port_expr), "%d", cfg->ports[0]);
    } else {
        port_expr[ppos++] = '{';
        port_expr[ppos++] = ' ';
        for (int i = 0; i < cfg->port_count; i++) {
            int n = snprintf(port_expr + ppos, sizeof(port_expr) - ppos, "%s%d", i ? ", " : "", cfg->ports[i]);
            if (n <= 0 || (size_t)n >= sizeof(port_expr) - ppos) return -1;
            ppos += (size_t)n;
        }
        snprintf(port_expr + ppos, sizeof(port_expr) - ppos, " }");
    }

    int n = snprintf(
        buf,
        buf_cap,
        "add table inet alfredspoof\n"
        "flush table inet alfredspoof\n"
        "add chain inet alfredspoof output { type filter hook output priority mangle; policy accept; }\n"
        "add rule inet alfredspoof output meta mark 0x%x accept\n"
        "add rule inet alfredspoof output ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
        "add rule inet alfredspoof output ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept\n"
        "add rule inet alfredspoof output tcp dport %s ct state established tcp flags & (fin | syn | rst | psh) == psh queue num %u bypass\n",
        cfg->fwmark,
        port_expr,
        (unsigned)cfg->queue_num
    );
    return (n > 0 && (size_t)n < buf_cap) ? 0 : -1;
}

int nft_install_rules(const spoof_config_t *cfg) {
    char script[2048];
    if (nft_format_rules(cfg, script, sizeof(script)) != 0) return -1;
    return run_nft_stdin(script);
}

int nft_cleanup_rules(void) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char *const args[] = { "nft", "delete", "table", "inet", "alfredspoof", NULL };
        execvp("nft", args);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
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

static int nfq_send_config_params(int fd, uint16_t queue_num, uint32_t *seq) {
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
    params.copy_range = htonl(2048);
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

static void nfq_send_verdict(int fd, uint16_t queue_num, uint32_t pkt_id_be, uint32_t verdict, uint32_t *seq) {
    uint8_t buf[128];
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
    nlh->nlmsg_len = (uint32_t)off;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    (void)sendto(fd, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst));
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

    uint32_t active_mask = cfg->tricks;
    if (active_mask & TRICK_AUTO) {
        active_mask = TRICK_TTL | TRICK_BADSEQ;
        if (pkt.has_ts) active_mask |= TRICK_BADTS;
    }

    const uint32_t order[] = { TRICK_BADTS, TRICK_TTL, TRICK_BADSEQ, TRICK_BADACK, TRICK_BADSUM, TRICK_BADMD5 };
    int rounds = (cfg->repeat >= 1 && cfg->repeat <= 8) ? cfg->repeat : 1;
    uint8_t decoy_buf[2048];
    uint8_t raw_buf[2200];
    int spoofed_any = 0;

    for (int r = 0; r < rounds; r++) {
        const char *fake_sni = cfg->fake_sni[0] ? cfg->fake_sni : spoof_pick_default_sni();
        size_t target_len = cfg->match_len ? pkt.payload_len : 0;
        size_t decoy_len = tls_build_decoy_hello(fake_sni, decoy_buf, sizeof(decoy_buf), target_len);
        if (decoy_len == 0) {
            decoy_len = tls_build_decoy_hello(fake_sni, decoy_buf, sizeof(decoy_buf), 0);
        }
        if (decoy_len == 0) continue;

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

            size_t raw_len = craft_fake_tcp_packet(&pkt, decoy_buf, decoy_len, &sp, raw_buf, sizeof(raw_buf));
            if (raw_len == 0) continue;

            if (rs) {
                if (raw_sender_inject(rs, &pkt, raw_buf, raw_len) == 0) {
                    spoofed_any = 1;
                    if (stats) stats->injected++;
                    if (cfg->verbose) {
                        fprintf(stderr, "[alfredspoof] spoof sni=%s -> fake=%s trick=0x%x ttl=%u len=%zu\n",
                                info.sni_host, fake_sni, bit, (unsigned)sp.ttl, raw_len);
                    }
                } else {
                    if (stats) stats->inject_errors++;
                }
            }
        }
    }

    if (spoofed_any && stats) stats->spoofed++;
}

int nfq_run_loop(const spoof_config_t *cfg, volatile sig_atomic_t *stop_flag, spoof_stats_t *stats) {
    if (!cfg) return -1;

    raw_sender_t rs;
    if (raw_sender_open(&rs, cfg->fwmark) != 0) {
        fprintf(stderr, "error: failed to open raw socket (need CAP_NET_RAW / root): %s\n", strerror(errno));
        return -1;
    }

    int nfq_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (nfq_fd < 0) {
        fprintf(stderr, "error: failed to open NETLINK_NETFILTER socket: %s\n", strerror(errno));
        raw_sender_close(&rs);
        return -1;
    }

    int rcvbuf = 4 * 1024 * 1024;
    (void)setsockopt(nfq_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 500000;
    (void)setsockopt(nfq_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(nfq_fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        fprintf(stderr, "error: failed to bind netlink socket: %s\n", strerror(errno));
        close(nfq_fd);
        raw_sender_close(&rs);
        return -1;
    }

    uint32_t seq = 0;
    if (nfq_send_config_bind(nfq_fd, cfg->queue_num, &seq) != 0 ||
        nfq_send_config_params(nfq_fd, cfg->queue_num, &seq) != 0) {
        fprintf(stderr, "error: failed to configure NFQUEUE %u (need CAP_NET_ADMIN / root): %s\n",
                (unsigned)cfg->queue_num, strerror(errno));
        close(nfq_fd);
        raw_sender_close(&rs);
        return -1;
    }

    flow_cache_t fc;
    flow_cache_init(&fc, 30);

    uint8_t recv_buf[8192];
    while (!stop_flag || !(*stop_flag)) {
        ssize_t n = recv(nfq_fd, recv_buf, sizeof(recv_buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (errno == ENOBUFS) continue;
            fprintf(stderr, "error: netlink recv failed: %s\n", strerror(errno));
            break;
        }
        if (n == 0) continue;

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
                    uint8_t *attr_ptr = (uint8_t *)nlh + hdr_len;
                    size_t attr_rem = nlh->nlmsg_len - hdr_len;

                    uint32_t pkt_id_be = 0;
                    int has_id = 0;
                    uint32_t pkt_mark = 0;
                    const uint8_t *payload = NULL;
                    size_t payload_len = 0;

                    while (attr_rem >= NLA_HDRLEN) {
                        struct nlattr *nla = (struct nlattr *)attr_ptr;
                        if (nla->nla_len < NLA_HDRLEN || nla->nla_len > attr_rem) break;
                        uint16_t type = (uint16_t)(nla->nla_type & NLA_TYPE_MASK);
                        uint8_t *val = attr_ptr + NLA_HDRLEN;
                        size_t vlen = (size_t)nla->nla_len - NLA_HDRLEN;

                        if (type == NFQA_PACKET_HDR && vlen >= sizeof(struct nfqnl_msg_packet_hdr)) {
                            struct nfqnl_msg_packet_hdr *ph = (struct nfqnl_msg_packet_hdr *)val;
                            pkt_id_be = ph->packet_id;
                            has_id = 1;
                        } else if (type == NFQA_MARK && vlen >= sizeof(uint32_t)) {
                            uint32_t m_be = 0;
                            memcpy(&m_be, val, sizeof(m_be));
                            pkt_mark = ntohl(m_be);
                        } else if (type == NFQA_PAYLOAD) {
                            payload = val;
                            payload_len = vlen;
                        }

                        size_t astep = NLA_ALIGN(nla->nla_len);
                        if (astep > attr_rem) break;
                        attr_ptr += astep;
                        attr_rem -= astep;
                    }

                    if (has_id) {
                        if (payload && payload_len > 0) {
                            nfq_process_payload(cfg, &fc, &rs, payload, payload_len, pkt_mark, stats);
                        }
                        /* Always fail-open NF_ACCEPT the original real packet untouched. */
                        nfq_send_verdict(nfq_fd, cfg->queue_num, pkt_id_be, NF_ACCEPT, &seq);
                    }
                }
            }

            size_t step = NLMSG_ALIGN(nlh->nlmsg_len);
            if (step > remaining) break;
            nlh = (struct nlmsghdr *)((uint8_t *)nlh + step);
            remaining -= (uint32_t)step;
        }
    }

    close(nfq_fd);
    raw_sender_close(&rs);
    return 0;
}
