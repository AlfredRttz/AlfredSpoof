#define _GNU_SOURCE
#include "relay.h"
#include "net_bypass.h"
#include "tls_craft.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#define RELAY_BUF_SZ 65536u
#define RELAY_PENDING_CAP 512

typedef struct {
    int used;
    uint64_t send_at_ms;
    int slot_idx;
    uint64_t gen_id;
    int need_wait_ack;
    parsed_tcp_t orig;
    uint8_t decoy[2048];
    size_t decoy_len;
    char fake_sni[256];
    char out_iface[16];
    uint32_t tricks;
} relay_pending_t;

typedef struct {
    const spoof_config_t *cfg;
    relay_table_t *rt;
    volatile sig_atomic_t *stop_flag;
    int init_rc;
    int init_done;
    pthread_mutex_t init_mu;
    pthread_cond_t init_cv;
} relay_nfq_ctx_t;

void relay_table_init(relay_table_t *rt, spoof_stats_t *stats) {
    memset(rt, 0, sizeof(*rt));
    pthread_mutex_init(&rt->lock, NULL);
    rt->next_gen = 1;
    rt->wake_efd = -1;
    rt->stats = stats;
    for (int i = 0; i < MAX_RELAY_SLOTS; i++) {
        rt->slots[i].client_fd = -1;
        rt->slots[i].server_fd = -1;
    }
}

void relay_table_destroy(relay_table_t *rt) {
    if (!rt) return;
    for (int i = 0; i < MAX_RELAY_SLOTS; i++) {
        relay_slot_t *s = &rt->slots[i];
        if (s->client_fd >= 0) close(s->client_fd);
        if (s->server_fd >= 0) close(s->server_fd);
        free(s->c2s_buf);
        free(s->s2c_buf);
        s->client_fd = -1;
        s->server_fd = -1;
        s->c2s_buf = NULL;
        s->s2c_buf = NULL;
        s->state = RS_FREE;
    }
    if (rt->wake_efd >= 0) {
        close(rt->wake_efd);
        rt->wake_efd = -1;
    }
    pthread_mutex_destroy(&rt->lock);
}

static void wake_relay_loop(relay_table_t *rt) {
    if (!rt || rt->wake_efd < 0) return;
    uint64_t one = 1;
    ssize_t w = write(rt->wake_efd, &one, sizeof(one));
    (void)w;
}

static int find_slot_locked(
    const relay_table_t *rt,
    int family,
    const uint8_t src_ip[16],
    uint16_t sport,
    const uint8_t dst_ip[16],
    uint16_t dport
) {
    size_t ip_len = (family == AF_INET) ? 4 : 16;
    for (int i = 0; i < MAX_RELAY_SLOTS; i++) {
        const relay_slot_t *s = &rt->slots[i];
        if (s->state == RS_FREE || s->state == RS_READY || s->state == RS_FAILED) continue;
        if (s->family == family && s->sport == sport && s->dport == dport &&
            memcmp(s->src_ip, src_ip, ip_len) == 0 &&
            memcmp(s->dst_ip, dst_ip, ip_len) == 0) {
            return i;
        }
    }
    return -1;
}

void relay_handle_packet_event(
    relay_table_t *rt,
    const spoof_config_t *cfg,
    uint8_t hook,
    const parsed_tcp_t *pkt,
    uint64_t now_ms,
    relay_action_t *act
) {
    memset(act, 0, sizeof(*act));
    act->verdict = NF_ACCEPT;
    if (!rt || !cfg || !pkt) return;

    uint8_t syn = (uint8_t)(pkt->flags & 0x02);
    uint8_t ack = (uint8_t)(pkt->flags & 0x10);
    uint8_t rst = (uint8_t)(pkt->flags & 0x04);
    uint8_t fin = (uint8_t)(pkt->flags & 0x01);

    pthread_mutex_lock(&rt->lock);

    int idx = -1;
    if (hook == NF_INET_LOCAL_OUT) {
        idx = find_slot_locked(rt, pkt->family, pkt->src_ip, pkt->sport, pkt->dst_ip, pkt->dport);
    } else if (hook == NF_INET_LOCAL_IN) {
        idx = find_slot_locked(rt, pkt->family, pkt->dst_ip, pkt->dport, pkt->src_ip, pkt->sport);
    }

    if (idx < 0) {
        pthread_mutex_unlock(&rt->lock);
        return;
    }

    relay_slot_t *s = &rt->slots[idx];

    if (rst || fin) {
        s->state = RS_FAILED;
        if (rt->stats) rt->stats->rst_aborts++;
        act->wake_relay = 1;
        pthread_mutex_unlock(&rt->lock);
        return;
    }

    if (hook == NF_INET_LOCAL_OUT) {
        if (s->state == RS_WAIT_SYN && syn && !ack) {
            s->syn_seq = pkt->seq;
            s->state = RS_WAIT_SYNACK;
        } else if (s->state == RS_WAIT_ACK && ack && !syn && pkt->payload_len == 0) {
            if (pkt->seq == (uint32_t)(s->syn_seq + 1u) &&
                pkt->ack == (uint32_t)(s->syn_ack_seq + 1u)) {
                uint32_t resolved = spoof_resolve_tricks(cfg, pkt);
                int need_wait = (cfg->wait_ack && ((resolved & ~TRICK_TTL) != 0)) ? 1 : 0;
                s->state = RS_WAIT_FAKE_ACK;
                s->fake_sent = 0;
                s->deadline_ms = now_ms + (uint64_t)(cfg->delay_ms > 0 ? cfg->delay_ms : 0) +
                                 (uint64_t)(cfg->ack_timeout_ms > 0 ? cfg->ack_timeout_ms : 2000);
                act->schedule_fake = 1;
                act->slot_idx = idx;
                act->gen_id = s->gen_id;
                act->need_wait_ack = need_wait;
            }
        }
    } else if (hook == NF_INET_LOCAL_IN) {
        if (s->state == RS_WAIT_SYNACK && syn && ack && pkt->payload_len == 0) {
            if (pkt->ack == (uint32_t)(s->syn_seq + 1u)) {
                s->syn_ack_seq = pkt->seq;
                s->state = RS_WAIT_ACK;
            }
        } else if (s->state == RS_WAIT_FAKE_ACK && s->fake_sent && ack && !syn && pkt->payload_len == 0) {
            if (pkt->seq == (uint32_t)(s->syn_ack_seq + 1u) &&
                pkt->ack == (uint32_t)(s->syn_seq + 1u)) {
                s->state = RS_READY;
                s->fake_acked = 1;
                if (rt->stats) {
                    rt->stats->fake_acked++;
                    rt->stats->dropped_dupacks++;
                }
                act->verdict = NF_DROP;
                act->wake_relay = 1;
            }
        }
    }

    pthread_mutex_unlock(&rt->lock);
}

static void relay_schedule_pending(
    relay_pending_t *pq,
    int slot_idx,
    uint64_t gen_id,
    int need_wait_ack,
    const parsed_tcp_t *orig,
    const uint8_t *decoy,
    size_t decoy_len,
    const char *fake_sni,
    const char *out_iface,
    uint32_t tricks,
    uint64_t send_at_ms
) {
    if (decoy_len > sizeof(pq[0].decoy)) return;
    for (int i = 0; i < RELAY_PENDING_CAP; i++) {
        if (!pq[i].used) {
            pq[i].used = 1;
            pq[i].send_at_ms = send_at_ms;
            pq[i].slot_idx = slot_idx;
            pq[i].gen_id = gen_id;
            pq[i].need_wait_ack = need_wait_ack;
            pq[i].orig = *orig;
            pq[i].orig.payload = NULL;
            pq[i].orig.payload_len = 0;
            memcpy(pq[i].decoy, decoy, decoy_len);
            pq[i].decoy_len = decoy_len;
            snprintf(pq[i].fake_sni, sizeof(pq[i].fake_sni), "%s", fake_sni);
            snprintf(pq[i].out_iface, sizeof(pq[i].out_iface), "%s", out_iface ? out_iface : "");
            pq[i].tricks = tricks;
            return;
        }
    }
}

static int relay_flush_pending(
    const spoof_config_t *cfg,
    relay_table_t *rt,
    raw_sender_t *rs,
    relay_pending_t *pq,
    uint64_t now_ms
) {
    int next_wait = 200;
    int rounds = (cfg->repeat >= 1 && cfg->repeat <= 8) ? cfg->repeat : 1;

    for (int i = 0; i < RELAY_PENDING_CAP; i++) {
        if (!pq[i].used) continue;
        if (now_ms < pq[i].send_at_ms) {
            uint64_t rem = pq[i].send_at_ms - now_ms;
            if (rem < (uint64_t)next_wait) next_wait = (int)(rem ? rem : 1);
            continue;
        }

        int should_send = 0;
        int need_wake = 0;
        pthread_mutex_lock(&rt->lock);
        relay_slot_t *s = &rt->slots[pq[i].slot_idx];
        if (s->gen_id == pq[i].gen_id && s->state == RS_WAIT_FAKE_ACK) {
            should_send = 1;
            /* Mark fake_sent before unlocking so the very next dup ACK matches cleanly. */
            s->fake_sent = 1;
            s->deadline_ms = now_ms + (uint64_t)(cfg->ack_timeout_ms > 0 ? cfg->ack_timeout_ms : 2000);
        }
        pthread_mutex_unlock(&rt->lock);

        if (should_send) {
            if (pq[i].out_iface[0]) {
                if (raw_sender_bind_device(rs, pq[i].orig.family, pq[i].out_iface) != 0 && cfg->verbose) {
                    fprintf(stderr, "[alfredspoof] warning: raw SO_BINDTODEVICE(%s) failed: %s\n",
                            pq[i].out_iface, strerror(errno));
                }
            } else {
                (void)raw_sender_bind_device(rs, pq[i].orig.family, "");
            }
            int spoofed_any = 0;
            for (int r = 0; r < rounds; r++) {
                if (spoof_inject_decoy(cfg, rs, &pq[i].orig, pq[i].decoy, pq[i].decoy_len,
                                       pq[i].fake_sni, "(relay-handshake)", pq[i].tricks, rt->stats) > 0) {
                    spoofed_any = 1;
                }
            }
            if (spoofed_any && rt->stats) rt->stats->spoofed++;

            pthread_mutex_lock(&rt->lock);
            relay_slot_t *s2 = &rt->slots[pq[i].slot_idx];
            if (s2->gen_id == pq[i].gen_id && s2->state == RS_WAIT_FAKE_ACK) {
                if (!spoofed_any) {
                    s2->state = cfg->strict_ack ? RS_FAILED : RS_READY;
                    need_wake = 1;
                } else if (!pq[i].need_wait_ack) {
                    s2->state = RS_READY;
                    need_wake = 1;
                }
            }
            pthread_mutex_unlock(&rt->lock);
            if (need_wake) wake_relay_loop(rt);
        }

        pq[i].used = 0;
    }
    return next_wait;
}

static void *relay_nfq_thread(void *arg) {
    relay_nfq_ctx_t *ctx = (relay_nfq_ctx_t *)arg;
    const spoof_config_t *cfg = ctx->cfg;
    relay_table_t *rt = ctx->rt;

    raw_sender_t rs;
    if (raw_sender_open(&rs, cfg->fwmark) != 0) {
        fprintf(stderr, "error: failed to open raw socket (need CAP_NET_RAW / root): %s\n", strerror(errno));
        pthread_mutex_lock(&ctx->init_mu);
        ctx->init_rc = -1;
        ctx->init_done = 1;
        pthread_cond_signal(&ctx->init_cv);
        pthread_mutex_unlock(&ctx->init_mu);
        return NULL;
    }

    uint32_t seq = 0;
    int nfq_fd = nfq_open_queue(cfg->queue_num, 256u, &seq);
    if (nfq_fd < 0) {
        fprintf(stderr, "error: failed to configure NFQUEUE %u (need CAP_NET_ADMIN / root): %s\n",
                (unsigned)cfg->queue_num, strerror(errno));
        raw_sender_close(&rs);
        pthread_mutex_lock(&ctx->init_mu);
        ctx->init_rc = -1;
        ctx->init_done = 1;
        pthread_cond_signal(&ctx->init_cv);
        pthread_mutex_unlock(&ctx->init_mu);
        return NULL;
    }

    relay_pending_t *pq = (relay_pending_t *)calloc(RELAY_PENDING_CAP, sizeof(*pq));
    if (!pq) {
        close(nfq_fd);
        raw_sender_close(&rs);
        pthread_mutex_lock(&ctx->init_mu);
        ctx->init_rc = -1;
        ctx->init_done = 1;
        pthread_cond_signal(&ctx->init_cv);
        pthread_mutex_unlock(&ctx->init_mu);
        return NULL;
    }

    pthread_mutex_lock(&ctx->init_mu);
    ctx->init_rc = 0;
    ctx->init_done = 1;
    pthread_cond_signal(&ctx->init_cv);
    pthread_mutex_unlock(&ctx->init_mu);

    uint8_t recv_buf[65536];
    while (!ctx->stop_flag || !(*ctx->stop_flag)) {
        uint64_t now_ms = spoof_monotonic_ms();
        int timeout_ms = relay_flush_pending(cfg, rt, &rs, pq, now_ms);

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
            break;
        }
        if (n == 0) continue;

        now_ms = spoof_monotonic_ms();
        uint32_t remaining = (uint32_t)n;
        struct nlmsghdr *nlh = (struct nlmsghdr *)recv_buf;
        while (remaining >= NLMSG_HDRLEN &&
               nlh->nlmsg_len >= NLMSG_HDRLEN &&
               nlh->nlmsg_len <= remaining) {
            if (nlh->nlmsg_type == (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET)) {
                size_t hdr_len = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct nfgenmsg));
                if (nlh->nlmsg_len >= hdr_len) {
                    nfq_pkt_meta_t meta;
                    nfq_parse_attrs((uint8_t *)nlh + hdr_len, nlh->nlmsg_len - hdr_len, &meta);
                    if (meta.has_id) {
                        uint32_t verdict = NF_ACCEPT;
                        relay_action_t act;
                        memset(&act, 0, sizeof(act));
                        parsed_tcp_t pkt;
                        int have_pkt = 0;

                        if (cfg->fwmark != 0 && meta.pkt_mark == cfg->fwmark) {
                            if (rt->stats) rt->stats->skipped_mark++;
                        } else if (meta.payload && meta.payload_len > 0 &&
                                   parse_tcp_packet(meta.payload, meta.payload_len, &pkt) == 0) {
                            have_pkt = 1;
                            if (rt->stats) rt->stats->packets++;
                            relay_handle_packet_event(rt, cfg, meta.hook, &pkt, now_ms, &act);
                            verdict = act.verdict;
                        }

                        /* Send verdict before injecting decoy so the real ACK leaves first.
                         * Explicitly attach NFQA_MARK = bypass_mark on outbound NF_ACCEPT so
                         * sing-box/Throne auto_redirect never re-captures reinjected packets! */
                        uint32_t out_mark = (verdict == NF_ACCEPT && meta.hook == NF_INET_LOCAL_OUT)
                            ? cfg->bypass_mark
                            : 0u;
                        nfq_send_verdict_mark(nfq_fd, cfg->queue_num, meta.pkt_id_be, verdict, out_mark, &seq);

                        if (act.wake_relay) wake_relay_loop(rt);

                        if (have_pkt && act.schedule_fake) {
                            char out_iface[16];
                            out_iface[0] = '\0';
                            pthread_mutex_lock(&rt->lock);
                            if (rt->slots[act.slot_idx].gen_id == act.gen_id) {
                                snprintf(out_iface, sizeof(out_iface), "%s", rt->slots[act.slot_idx].out_iface);
                            }
                            pthread_mutex_unlock(&rt->lock);

                            char fake_sni[256];
                            spoof_pick_sni(cfg->fake_sni, fake_sni, sizeof(fake_sni));
                            uint8_t decoy_buf[2048];
                            size_t dlen = tls_build_decoy_hello_ex(
                                fake_sni, cfg->decoy_profile, decoy_buf, sizeof(decoy_buf), 0
                            );
                            if (dlen > 0) {
                                uint32_t tricks = spoof_resolve_tricks(cfg, &pkt);
                                uint64_t due = now_ms + (uint64_t)(cfg->delay_ms > 0 ? cfg->delay_ms : 0);
                                relay_schedule_pending(
                                    pq, act.slot_idx, act.gen_id, act.need_wait_ack,
                                    &pkt, decoy_buf, dlen, fake_sni, out_iface, tricks, due
                                );
                            } else {
                                pthread_mutex_lock(&rt->lock);
                                relay_slot_t *s = &rt->slots[act.slot_idx];
                                if (s->gen_id == act.gen_id && s->state == RS_WAIT_FAKE_ACK) {
                                    s->state = cfg->strict_ack ? RS_FAILED : RS_READY;
                                }
                                pthread_mutex_unlock(&rt->lock);
                                wake_relay_loop(rt);
                            }
                        }
                    }
                }
            }

            size_t step = NLMSG_ALIGN(nlh->nlmsg_len);
            if (step > remaining) break;
            nlh = (struct nlmsghdr *)((uint8_t *)nlh + step);
            remaining -= (uint32_t)step;
        }

        (void)relay_flush_pending(cfg, rt, &rs, pq, spoof_monotonic_ms());
    }

    free(pq);
    close(nfq_fd);
    raw_sender_close(&rs);
    return NULL;
}

static int resolve_host_addr(const char *host, uint16_t port, int passive, struct sockaddr_storage *out, socklen_t *out_len) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (passive) hints.ai_flags = AI_PASSIVE;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo *res = NULL;
    const char *node = (host && host[0]) ? host : NULL;
    if (getaddrinfo(node, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *out_len = res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

int relay_resolve_connect_addr(
    const spoof_config_t *cfg,
    int *out_family,
    char *out_ip_str,
    size_t ip_str_cap
) {
    if (!cfg || !cfg->connect_host[0] || !out_family || !out_ip_str || ip_str_cap == 0) return -1;
    struct sockaddr_storage ss;
    socklen_t sslen = 0;
    if (resolve_host_addr(cfg->connect_host, cfg->connect_port, 0, &ss, &sslen) != 0) return -1;
    *out_family = ss.ss_family;
    if (ss.ss_family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)&ss;
        if (!inet_ntop(AF_INET, &in->sin_addr, out_ip_str, (socklen_t)ip_str_cap)) return -1;
        return 0;
    }
    if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ss;
        if (!inet_ntop(AF_INET6, &in6->sin6_addr, out_ip_str, (socklen_t)ip_str_cap)) return -1;
        return 0;
    }
    return -1;
}

static int detect_local_addr(const struct sockaddr_storage *dst, socklen_t dst_len, struct sockaddr_storage *local, socklen_t *local_len) {
    int fd = socket(dst->ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_storage probe = *dst;
    if (probe.ss_family == AF_INET) {
        ((struct sockaddr_in *)&probe)->sin_port = htons(53);
    } else if (probe.ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)&probe)->sin6_port = htons(53);
    }
    if (connect(fd, (struct sockaddr *)&probe, dst_len) != 0) {
        close(fd);
        return -1;
    }
    *local_len = sizeof(*local);
    int rc = getsockname(fd, (struct sockaddr *)local, local_len);
    close(fd);
    if (rc != 0) return -1;
    if (local->ss_family == AF_INET) {
        ((struct sockaddr_in *)local)->sin_port = 0;
    } else if (local->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)local)->sin6_port = 0;
    }
    return 0;
}

static void tune_tcp_socket(int fd) {
    int one = 1;
    int idle = 11, intvl = 2, cnt = 3;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
}

static void close_slot(relay_table_t *rt, int idx) {
    pthread_mutex_lock(&rt->lock);
    relay_slot_t *s = &rt->slots[idx];
    int cfd = s->client_fd;
    int sfd = s->server_fd;
    uint8_t *cb = s->c2s_buf;
    uint8_t *sb = s->s2c_buf;
    memset(s, 0, sizeof(*s));
    s->client_fd = -1;
    s->server_fd = -1;
    s->state = RS_FREE;
    pthread_mutex_unlock(&rt->lock);

    if (cfd >= 0) close(cfd);
    if (sfd >= 0) close(sfd);
    free(cb);
    free(sb);
}

static int ensure_buffers(relay_slot_t *s) {
    if (!s->c2s_buf) s->c2s_buf = (uint8_t *)malloc(RELAY_BUF_SZ);
    if (!s->s2c_buf) s->s2c_buf = (uint8_t *)malloc(RELAY_BUF_SZ);
    return (s->c2s_buf && s->s2c_buf) ? 0 : -1;
}

static int pump_read(int fd, uint8_t *buf, size_t *off, size_t *len, int *eof_flag) {
    if (*len >= RELAY_BUF_SZ || *eof_flag) return 0;
    if (*off > 0) {
        memmove(buf, buf + *off, *len);
        *off = 0;
    }
    ssize_t r = recv(fd, buf + *len, RELAY_BUF_SZ - *len, 0);
    if (r > 0) {
        *len += (size_t)r;
        return 0;
    }
    if (r == 0) {
        *eof_flag = 1;
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    return -1;
}

static int pump_write(int fd, uint8_t *buf, size_t *off, size_t *len) {
    if (*len == 0) return 0;
    ssize_t w = send(fd, buf + *off, *len, MSG_NOSIGNAL);
    if (w > 0) {
        *off += (size_t)w;
        *len -= (size_t)w;
        if (*len == 0) *off = 0;
        return 0;
    }
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    return -1;
}

static int accept_relay_conn(
    const spoof_config_t *cfg,
    relay_table_t *rt,
    int listen_fd,
    const struct sockaddr_storage *connect_ss,
    socklen_t connect_len,
    uint64_t now_ms
) {
    int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (cfd < 0) return -1;
    tune_tcp_socket(cfd);

    struct sockaddr_storage local_ss;
    socklen_t local_len = 0;
    char out_iface[16];
    out_iface[0] = '\0';
    int use_bind_dev = 0;

    if (!net_is_loopback_addr((const struct sockaddr *)connect_ss)) {
        int rrc = net_detect_physical_route(
            connect_ss->ss_family, cfg->interface, out_iface, sizeof(out_iface), &local_ss, &local_len
        );
        if (rrc == 0) {
            use_bind_dev = 1;
        } else if (detect_local_addr(connect_ss, connect_len, &local_ss, &local_len) != 0) {
            close(cfd);
            return -1;
        }
    } else if (detect_local_addr(connect_ss, connect_len, &local_ss, &local_len) != 0) {
        close(cfd);
        return -1;
    }

    int sfd = socket(connect_ss->ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
        close(cfd);
        return -1;
    }
    if (use_bind_dev && out_iface[0]) {
        if (net_bind_device(sfd, out_iface) != 0) {
            if (cfg->verbose) {
                fprintf(stderr, "[alfredspoof] warning: SO_BINDTODEVICE(%s) failed: %s\n",
                        out_iface, strerror(errno));
            }
            out_iface[0] = '\0';
        }
    }
    if (cfg->relay_mark != 0) {
        if (setsockopt(sfd, SOL_SOCKET, SO_MARK, &cfg->relay_mark, sizeof(cfg->relay_mark)) != 0) {
            fprintf(stderr, "error: failed to set SO_MARK=0x%x on relay socket (need CAP_NET_ADMIN / root): %s\n",
                    cfg->relay_mark, strerror(errno));
            close(sfd);
            close(cfd);
            return -1;
        }
    }
    tune_tcp_socket(sfd);

    if (bind(sfd, (struct sockaddr *)&local_ss, local_len) != 0) {
        if (cfg->verbose) {
            fprintf(stderr, "[alfredspoof] relay bind failed (iface=%s): %s\n",
                    out_iface[0] ? out_iface : "default", strerror(errno));
        }
        close(sfd);
        close(cfd);
        return -1;
    }
    local_len = sizeof(local_ss);
    if (getsockname(sfd, (struct sockaddr *)&local_ss, &local_len) != 0) {
        close(sfd);
        close(cfd);
        return -1;
    }

    int max_c = (cfg->max_conns >= 1 && cfg->max_conns <= MAX_RELAY_SLOTS) ? cfg->max_conns : MAX_RELAY_SLOTS;
    int slot_idx = -1;
    int active = 0;
    pthread_mutex_lock(&rt->lock);
    for (int i = 0; i < MAX_RELAY_SLOTS; i++) {
        if (rt->slots[i].state != RS_FREE) active++;
        else if (slot_idx < 0) slot_idx = i;
    }
    if (active >= max_c || slot_idx < 0) {
        pthread_mutex_unlock(&rt->lock);
        close(sfd);
        close(cfd);
        return -1;
    }

    relay_slot_t *s = &rt->slots[slot_idx];
    memset(s, 0, sizeof(*s));
    s->state = RS_WAIT_SYN;
    s->gen_id = rt->next_gen++;
    s->family = connect_ss->ss_family;
    if (s->family == AF_INET) {
        struct sockaddr_in *lin = (struct sockaddr_in *)&local_ss;
        struct sockaddr_in *din = (struct sockaddr_in *)connect_ss;
        memcpy(s->src_ip, &lin->sin_addr, 4);
        memcpy(s->dst_ip, &din->sin_addr, 4);
        s->sport = ntohs(lin->sin_port);
        s->dport = ntohs(din->sin_port);
    } else {
        struct sockaddr_in6 *lin6 = (struct sockaddr_in6 *)&local_ss;
        struct sockaddr_in6 *din6 = (struct sockaddr_in6 *)connect_ss;
        memcpy(s->src_ip, &lin6->sin6_addr, 16);
        memcpy(s->dst_ip, &din6->sin6_addr, 16);
        s->sport = ntohs(lin6->sin6_port);
        s->dport = ntohs(din6->sin6_port);
    }
    s->client_fd = cfd;
    s->server_fd = sfd;
    s->connecting = 1;
    s->deadline_ms = now_ms + 5000u;
    snprintf(s->out_iface, sizeof(s->out_iface), "%s", out_iface);
    if (rt->stats) rt->stats->relay_conns++;
    pthread_mutex_unlock(&rt->lock);

    int crc = connect(sfd, (struct sockaddr *)connect_ss, connect_len);
    if (crc < 0 && errno != EINPROGRESS) {
        if (cfg->verbose) {
            fprintf(stderr, "[alfredspoof] relay connect failed: %s\n", strerror(errno));
        }
        close_slot(rt, slot_idx);
        return -1;
    }
    if (crc == 0) {
        pthread_mutex_lock(&rt->lock);
        if (s->state != RS_FREE) s->connecting = 0;
        pthread_mutex_unlock(&rt->lock);
    }
    return 0;
}

int relay_run(const spoof_config_t *cfg, volatile sig_atomic_t *stop_flag, spoof_stats_t *stats) {
    if (!cfg || !cfg->connect_host[0]) {
        fprintf(stderr, "error: relay mode requires --connect <IP:PORT> or CONNECT_IP\n");
        return -1;
    }

    struct sockaddr_storage connect_ss;
    socklen_t connect_len = 0;
    if (resolve_host_addr(cfg->connect_host, cfg->connect_port, 0, &connect_ss, &connect_len) != 0) {
        fprintf(stderr, "error: failed to resolve connect target %s:%u\n",
                cfg->connect_host, (unsigned)cfg->connect_port);
        return -1;
    }

    if (!net_is_loopback_addr((const struct sockaddr *)&connect_ss)) {
        char phys_if[16];
        char tun_if[32];
        struct sockaddr_storage phys_src;
        socklen_t phys_src_len = 0;
        int has_tun = net_has_active_tun(tun_if, sizeof(tun_if));
        if (net_detect_physical_route(connect_ss.ss_family, cfg->interface, phys_if, sizeof(phys_if), &phys_src, &phys_src_len) == 0) {
            char src_str[INET6_ADDRSTRLEN] = "?";
            if (phys_src.ss_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)&phys_src)->sin_addr, src_str, sizeof(src_str));
            } else if (phys_src.ss_family == AF_INET6) {
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&phys_src)->sin6_addr, src_str, sizeof(src_str));
            }
            if (has_tun) {
                fprintf(stderr, "[alfredspoof] bypass-tun: detected '%s', binding outbound & decoy to physical '%s' (%s)\n",
                        tun_if, phys_if, src_str);
            } else {
                fprintf(stderr, "[alfredspoof] bypass-tun: ready (physical '%s', src=%s)\n", phys_if, src_str);
            }
        }
    }

    struct sockaddr_storage listen_ss;
    socklen_t listen_len = 0;
    if (resolve_host_addr(cfg->listen_host, cfg->listen_port, 1, &listen_ss, &listen_len) != 0) {
        fprintf(stderr, "error: failed to resolve listen address %s:%u\n",
                cfg->listen_host, (unsigned)cfg->listen_port);
        return -1;
    }

    int listen_fd = socket(listen_ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "error: failed to create listen socket: %s\n", strerror(errno));
        return -1;
    }
    int one = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(listen_fd, (struct sockaddr *)&listen_ss, listen_len) != 0 ||
        listen(listen_fd, 512) != 0) {
        fprintf(stderr, "error: failed to bind/listen on %s:%u: %s\n",
                cfg->listen_host, (unsigned)cfg->listen_port, strerror(errno));
        close(listen_fd);
        return -1;
    }

    relay_table_t rt;
    relay_table_init(&rt, stats);
    rt.wake_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (rt.wake_efd < 0) {
        relay_table_destroy(&rt);
        close(listen_fd);
        return -1;
    }

    relay_nfq_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cfg = cfg;
    ctx.rt = &rt;
    ctx.stop_flag = stop_flag;
    pthread_mutex_init(&ctx.init_mu, NULL);
    pthread_cond_init(&ctx.init_cv, NULL);

    pthread_t nfq_th;
    if (pthread_create(&nfq_th, NULL, relay_nfq_thread, &ctx) != 0) {
        pthread_cond_destroy(&ctx.init_cv);
        pthread_mutex_destroy(&ctx.init_mu);
        relay_table_destroy(&rt);
        close(listen_fd);
        return -1;
    }

    pthread_mutex_lock(&ctx.init_mu);
    while (!ctx.init_done) pthread_cond_wait(&ctx.init_cv, &ctx.init_mu);
    int init_rc = ctx.init_rc;
    pthread_mutex_unlock(&ctx.init_mu);

    if (init_rc != 0) {
        pthread_join(nfq_th, NULL);
        pthread_cond_destroy(&ctx.init_cv);
        pthread_mutex_destroy(&ctx.init_mu);
        relay_table_destroy(&rt);
        close(listen_fd);
        return -1;
    }

    struct pollfd pfds[2 + MAX_RELAY_SLOTS * 2];
    int pfd_slot[2 + MAX_RELAY_SLOTS * 2];
    int pfd_is_server[2 + MAX_RELAY_SLOTS * 2];

    while (!stop_flag || !(*stop_flag)) {
        uint64_t now_ms = spoof_monotonic_ms();
        int timeout_ms = 200;
        nfds_t nfds = 0;

        pfds[nfds].fd = listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_slot[nfds] = -1;
        pfd_is_server[nfds] = 0;
        nfds++;

        pfds[nfds].fd = rt.wake_efd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_slot[nfds] = -1;
        pfd_is_server[nfds] = 0;
        nfds++;

        int to_close[MAX_RELAY_SLOTS];
        int n_close = 0;

        pthread_mutex_lock(&rt.lock);
        for (int i = 0; i < MAX_RELAY_SLOTS; i++) {
            relay_slot_t *s = &rt.slots[i];
            if (s->state == RS_FREE) continue;
            if (s->state == RS_FAILED) {
                to_close[n_close++] = i;
                continue;
            }
            if (s->state != RS_READY) {
                if (now_ms >= s->deadline_ms) {
                    if (s->state == RS_WAIT_FAKE_ACK) {
                        if (rt.stats) rt.stats->ack_timeouts++;
                        if (cfg->strict_ack) {
                            to_close[n_close++] = i;
                            continue;
                        }
                        if (cfg->verbose) {
                            fprintf(stderr, "[alfredspoof] relay dup-ack timeout; starting relay\n");
                        }
                        s->state = RS_READY;
                    } else if (s->connecting || cfg->strict_ack) {
                        to_close[n_close++] = i;
                        continue;
                    } else {
                        if (cfg->verbose) {
                            fprintf(stderr, "[alfredspoof] relay handshake hook timeout (check --nft); relaying directly\n");
                        }
                        s->state = RS_READY;
                    }
                } else {
                    uint64_t rem = s->deadline_ms - now_ms;
                    if (rem < (uint64_t)timeout_ms) timeout_ms = (int)(rem ? rem : 1);
                }
            }

            if (s->state == RS_READY) {
                if (ensure_buffers(s) != 0) {
                    to_close[n_close++] = i;
                    continue;
                }
                short ce = 0, se = 0;
                if (!s->c_eof && s->c2s_len < RELAY_BUF_SZ) ce |= POLLIN;
                if (s->s2c_len > 0) ce |= POLLOUT;
                if (!s->s_eof && s->s2c_len < RELAY_BUF_SZ) se |= POLLIN;
                if (s->c2s_len > 0) se |= POLLOUT;

                pfds[nfds].fd = s->client_fd;
                pfds[nfds].events = ce;
                pfds[nfds].revents = 0;
                pfd_slot[nfds] = i;
                pfd_is_server[nfds] = 0;
                nfds++;

                pfds[nfds].fd = s->server_fd;
                pfds[nfds].events = se;
                pfds[nfds].revents = 0;
                pfd_slot[nfds] = i;
                pfd_is_server[nfds] = 1;
                nfds++;
            } else {
                pfds[nfds].fd = s->client_fd;
                pfds[nfds].events = 0;
                pfds[nfds].revents = 0;
                pfd_slot[nfds] = i;
                pfd_is_server[nfds] = 0;
                nfds++;

                pfds[nfds].fd = s->server_fd;
                pfds[nfds].events = s->connecting ? POLLOUT : 0;
                pfds[nfds].revents = 0;
                pfd_slot[nfds] = i;
                pfd_is_server[nfds] = 1;
                nfds++;
            }
        }
        pthread_mutex_unlock(&rt.lock);

        for (int i = 0; i < n_close; i++) close_slot(&rt, to_close[i]);

        int prc = poll(pfds, nfds, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;

        if (pfds[0].revents & POLLIN) {
            while (accept_relay_conn(cfg, &rt, listen_fd, &connect_ss, connect_len, spoof_monotonic_ms()) == 0) {}
        }
        if (pfds[1].revents & POLLIN) {
            uint64_t val = 0;
            while (read(rt.wake_efd, &val, sizeof(val)) > 0) {}
        }

        for (nfds_t k = 2; k < nfds; k++) {
            short re = pfds[k].revents;
            if (re == 0) continue;
            int idx = pfd_slot[k];
            int is_srv = pfd_is_server[k];
            int drop_slot = 0;

            relay_slot_t *s = &rt.slots[idx];
            pthread_mutex_lock(&rt.lock);
            int state = s->state;
            int cfd = s->client_fd;
            int sfd = s->server_fd;
            int connecting = s->connecting;
            pthread_mutex_unlock(&rt.lock);

            if (state == RS_FREE || state == RS_FAILED) {
                if (state == RS_FAILED) close_slot(&rt, idx);
                continue;
            }

            if (state != RS_READY) {
                if (is_srv && connecting && (re & (POLLOUT | POLLERR | POLLHUP))) {
                    int err = 0;
                    socklen_t elen = sizeof(err);
                    if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
                        drop_slot = 1;
                    } else {
                        pthread_mutex_lock(&rt.lock);
                        if (s->state != RS_FREE) {
                            s->connecting = 0;
                            if (s->state == RS_WAIT_SYN) {
                                uint64_t cap = spoof_monotonic_ms() + (uint64_t)(cfg->ack_timeout_ms > 0 ? cfg->ack_timeout_ms : 2000);
                                if (cap < s->deadline_ms) s->deadline_ms = cap;
                            }
                        }
                        pthread_mutex_unlock(&rt.lock);
                    }
                } else if (re & (POLLERR | POLLHUP | POLLNVAL)) {
                    drop_slot = 1;
                }
            } else {
                if (re & (POLLERR | POLLNVAL)) {
                    drop_slot = 1;
                } else if (!is_srv) {
                    if (re & (POLLIN | POLLHUP)) {
                        if (pump_read(cfd, s->c2s_buf, &s->c2s_off, &s->c2s_len, &s->c_eof) != 0) drop_slot = 1;
                    }
                    if (!drop_slot && (re & POLLOUT)) {
                        if (pump_write(cfd, s->s2c_buf, &s->s2c_off, &s->s2c_len) != 0) drop_slot = 1;
                    }
                } else {
                    if (re & (POLLIN | POLLHUP)) {
                        if (pump_read(sfd, s->s2c_buf, &s->s2c_off, &s->s2c_len, &s->s_eof) != 0) drop_slot = 1;
                    }
                    if (!drop_slot && (re & POLLOUT)) {
                        if (pump_write(sfd, s->c2s_buf, &s->c2s_off, &s->c2s_len) != 0) drop_slot = 1;
                    }
                }

                if (!drop_slot) {
                    /* Flush immediately on newly read data so latency stays minimal. */
                    if (s->c2s_len > 0 && pump_write(sfd, s->c2s_buf, &s->c2s_off, &s->c2s_len) != 0) drop_slot = 1;
                    if (!drop_slot && s->s2c_len > 0 && pump_write(cfd, s->s2c_buf, &s->s2c_off, &s->s2c_len) != 0) drop_slot = 1;
                }
                if (!drop_slot) {
                    if (s->c_eof && s->c2s_len == 0 && !s->c_shut) {
                        (void)shutdown(sfd, SHUT_WR);
                        s->c_shut = 1;
                    }
                    if (s->s_eof && s->s2c_len == 0 && !s->s_shut) {
                        (void)shutdown(cfd, SHUT_WR);
                        s->s_shut = 1;
                    }
                    if (s->c_shut && s->s_shut) drop_slot = 1;
                }
            }

            if (drop_slot) close_slot(&rt, idx);
        }
    }

    pthread_join(nfq_th, NULL);
    pthread_cond_destroy(&ctx.init_cv);
    pthread_mutex_destroy(&ctx.init_mu);
    relay_table_destroy(&rt);
    close(listen_fd);
    return 0;
}
