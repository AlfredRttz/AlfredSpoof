#define _GNU_SOURCE
#include "../src/config.h"
#include "../src/flow_cache.h"
#include "../src/net_bypass.h"
#include "../src/nfq.h"
#include "../src/packet_craft.h"
#include "../src/relay.h"
#include "../src/tls_craft.h"

#include <arpa/inet.h>
#include <assert.h>
#include <linux/netfilter.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int has_tls_ext(const uint8_t *buf, size_t len, uint16_t want_ext) {
    if (len < 44 || buf[0] != 0x16 || buf[5] != 0x01) return 0;
    size_t off = 9 + 2 + 32;
    uint8_t sid_len = buf[off++];
    off += sid_len;
    uint16_t cs_len = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
    off += 2 + cs_len;
    uint8_t comp_len = buf[off++];
    off += comp_len;
    uint16_t ext_total = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
    off += 2;
    size_t end = off + ext_total;
    if (end > len) end = len;
    while (off + 4 <= end) {
        uint16_t et = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
        uint16_t el = (uint16_t)(((uint16_t)buf[off + 2] << 8) | buf[off + 3]);
        if (et == want_ext) return 1;
        off += 4 + el;
    }
    return 0;
}

static void test_tls_decoy_and_parse(void) {
    uint8_t buf[1024];
    /* Default decoy pads to realistic 517-byte TLS 1.3 ClientHello with X25519 key_share. */
    size_t n = tls_build_decoy_hello("auth.vercel.com", buf, sizeof(buf), 0);
    assert(n == 517);
    assert(has_tls_ext(buf, n, 0x0033)); /* key_share */
    assert(has_tls_ext(buf, n, 0x0010)); /* ALPN */
    assert(has_tls_ext(buf, n, 0x0015)); /* padding */
    tls_hello_info_t info;
    assert(tls_parse_client_hello(buf, n, &info) == 1);
    assert(info.is_client_hello == 1);
    assert(strcmp(info.sni_host, "auth.vercel.com") == 0);

    /* Explicit compact target_len still works cleanly. */
    size_t n2 = tls_build_decoy_hello("cdn.example.net", buf, sizeof(buf), 320);
    assert(n2 == 320);
    assert(tls_parse_client_hello(buf, n2, &info) == 1);
    assert(strcmp(info.sni_host, "cdn.example.net") == 0);

    /* PQ hybrid X25519MLKEM768 decoy profile and compact profile. */
    uint8_t pq_buf[2500];
    size_t npq = tls_build_decoy_hello_ex("www.cloudflare.com", DECOY_PROFILE_PQ, pq_buf, sizeof(pq_buf), 0);
    assert(npq > 1400 && npq < 2048);
    assert(has_tls_ext(pq_buf, npq, 0x0033));
    assert(tls_parse_client_hello(pq_buf, npq, &info) == 1);
    assert(strcmp(info.sni_host, "www.cloudflare.com") == 0);

    size_t ncmp = tls_build_decoy_hello_ex("cdn.jsdelivr.net", DECOY_PROFILE_COMPACT, buf, sizeof(buf), 0);
    assert(ncmp > 60 && ncmp < 200);
    assert(tls_parse_client_hello(buf, ncmp, &info) == 1);
    assert(strcmp(info.sni_host, "cdn.jsdelivr.net") == 0);

    /* Comma-separated custom SNI pool selection. */
    char picked[128];
    spoof_pick_sni("a.example.com, b.example.com", picked, sizeof(picked));
    assert(strcmp(picked, "a.example.com") == 0 || strcmp(picked, "b.example.com") == 0);
    spoof_pick_sni("www.microsoft.com", picked, sizeof(picked));
    assert(strcmp(picked, "www.microsoft.com") == 0);
    printf("PASS test_tls_decoy_and_parse\n");
}

static void test_ipv4_and_ipv6_craft_and_parse(void) {
    uint8_t hello[600];
    size_t hlen = tls_build_decoy_hello("www.cloudflare.com", hello, sizeof(hello), 0);
    assert(hlen == 517);

    parsed_tcp_t orig4;
    memset(&orig4, 0, sizeof(orig4));
    orig4.family = AF_INET;
    orig4.orig_ip_id = 0x2000u;
    orig4.orig_ttl = 64;
    inet_pton(AF_INET, "10.0.0.2", orig4.src_ip);
    inet_pton(AF_INET, "188.114.98.0", orig4.dst_ip);
    orig4.sport = 51234;
    orig4.dport = 443;
    orig4.seq = 100000;
    orig4.ack = 500000;
    orig4.window = 502;
    orig4.has_ts = 1;
    orig4.ts_val = 1234567;
    orig4.ts_ecr = 7654321;

    uint8_t fake_pkt[1600];
    spoof_params_t sp;
    memset(&sp, 0, sizeof(sp));

    /* Exact left-edge preseq (syn_seq + 1 - fake_len) + bumped IP ID + preserved TS. */
    sp.trick = TRICK_PRESEQ;
    size_t flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(flen == 20 + 32 + hlen);
    parsed_tcp_t parsed4;
    assert(parse_tcp_packet(fake_pkt, flen, &parsed4) == 0);
    assert(parsed4.seq == (uint32_t)(orig4.seq - (uint32_t)hlen));
    assert(parsed4.orig_ip_id == 0x2001u);
    assert(parsed4.has_ts == 1 && parsed4.ts_val == orig4.ts_val);

    sp.trick = TRICK_BADTS;
    sp.ts_delta = 600000;
    flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(flen == 20 + 32 + hlen);
    assert(parse_tcp_packet(fake_pkt, flen, &parsed4) == 0);
    assert(parsed4.has_ts == 1 && parsed4.ts_val == orig4.ts_val - 600000);
    assert(parsed4.seq == orig4.seq);

    sp.trick = TRICK_TTL;
    sp.ttl = 5;
    flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(parse_tcp_packet(fake_pkt, flen, &parsed4) == 0);
    assert(parsed4.orig_ttl == 5 && parsed4.seq == orig4.seq);

    sp.trick = TRICK_BADSEQ;
    sp.seq_offset = -12345;
    flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(parse_tcp_packet(fake_pkt, flen, &parsed4) == 0);
    assert(parsed4.seq == (uint32_t)(orig4.seq - 12345));

    sp.trick = TRICK_BADACK;
    sp.ack_delta = 66000;
    flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(parse_tcp_packet(fake_pkt, flen, &parsed4) == 0);
    assert(parsed4.ack == orig4.ack - 66000);

    sp.trick = TRICK_BADSUM;
    uint8_t good_pkt[1600];
    spoof_params_t sp_ttl = { .trick = TRICK_TTL, .ttl = 64 };
    size_t glen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp_ttl, good_pkt, sizeof(good_pkt));
    flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(flen == glen);
    assert(fake_pkt[20 + 16] == (uint8_t)(good_pkt[20 + 16] ^ 0xFF));
    assert(fake_pkt[20 + 17] == (uint8_t)(good_pkt[20 + 17] ^ 0xFF));

    /* IPv6 preseq round-trip. */
    parsed_tcp_t orig6 = orig4;
    orig6.family = AF_INET6;
    inet_pton(AF_INET6, "2001:db8::1", orig6.src_ip);
    inet_pton(AF_INET6, "2606:4700:4700::1111", orig6.dst_ip);
    sp.trick = TRICK_PRESEQ;
    size_t len6 = craft_fake_tcp_packet(&orig6, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(len6 == 40 + 32 + hlen);
    parsed_tcp_t parsed6;
    assert(parse_tcp_packet(fake_pkt, len6, &parsed6) == 0);
    assert(parsed6.family == AF_INET6);
    assert(parsed6.seq == (uint32_t)(orig6.seq - (uint32_t)hlen));
    assert(parsed6.has_ts == 1 && parsed6.ts_val == orig6.ts_val);
    assert(memcmp(parsed6.dst_ip, orig6.dst_ip, 16) == 0);
    assert(parsed6.payload_len == hlen);
    printf("PASS test_ipv4_and_ipv6_craft_and_parse\n");
}

static void test_config_json_and_nft_format(void) {
    spoof_config_t cfg;
    config_init_defaults(&cfg);

    uint32_t mask = 0;
    assert(config_parse_tricks("preseq,badts,ttl,badseq", &mask) == 0);
    assert(mask == (TRICK_PRESEQ | TRICK_BADTS | TRICK_TTL | TRICK_BADSEQ));
    assert(config_parse_tricks("wrong_seq", &mask) == 0 && mask == TRICK_PRESEQ);
    assert(config_parse_tricks("bogus", &mask) != 0);

    char host[128];
    uint16_t port = 0;
    assert(config_parse_hostport("127.0.0.1:40443", host, sizeof(host), &port) == 0);
    assert(strcmp(host, "127.0.0.1") == 0 && port == 40443);
    assert(config_parse_hostport("[::1]:8443", host, sizeof(host), &port) == 0);
    assert(strcmp(host, "::1") == 0 && port == 8443);
    assert(config_parse_hostport("badinput", host, sizeof(host), &port) != 0);

    /* Load flat patterniha-style config.json -> auto-selects relay + preseq + queue 221. */
    char tmp[] = "/tmp/alfredspoof_test_XXXXXX";
    int fd = mkstemp(tmp);
    assert(fd >= 0);
    const char *json =
        "{\n"
        "  \"LISTEN_HOST\": \"0.0.0.0\",\n"
        "  \"LISTEN_PORT\": 40443,\n"
        "  \"CONNECT_IP\": \"188.114.98.0\",\n"
        "  \"CONNECT_PORT\": 443,\n"
        "  \"FAKE_SNI\": \"auth.vercel.com\"\n"
        "}\n";
    ssize_t w = write(fd, json, strlen(json));
    assert(w == (ssize_t)strlen(json));
    close(fd);

    spoof_config_t jcfg;
    config_init_defaults(&jcfg);
    assert(config_load_file(&jcfg, tmp) == 0);
    unlink(tmp);
    assert(jcfg.mode == MODE_RELAY);
    assert(jcfg.tricks == TRICK_PRESEQ);
    assert(jcfg.queue_num == 221);
    assert(strcmp(jcfg.listen_host, "0.0.0.0") == 0 && jcfg.listen_port == 40443);
    assert(strcmp(jcfg.connect_host, "188.114.98.0") == 0 && jcfg.connect_port == 443);
    assert(strcmp(jcfg.fake_sni, "auth.vercel.com") == 0);

    char rules[4096];
    assert(nft_format_relay_rules(&jcfg, AF_INET, "188.114.98.0", rules, sizeof(rules)) == 0);
    assert(strstr(rules, "table inet alfredspoof_relay") != NULL);
    assert(strstr(rules, "type route hook output priority -160") != NULL);
    assert(strstr(rules, "meta mark 0x51500f meta mark set 0x2024 ct mark set 0x2024 accept") != NULL);
    assert(strstr(rules, "meta mark 0x51500e ip daddr 188.114.98.0 tcp dport 443 meta length <= 128 meta mark set 0x2024 ct mark set 0x2024 queue num 221 bypass") != NULL);
    assert(strstr(rules, "meta mark 0x51500e meta mark set 0x2024 ct mark set 0x2024 accept") != NULL);
    assert(strstr(rules, "ip saddr 188.114.98.0 tcp sport 443 meta length <= 128 queue num 221 bypass") != NULL);

    /* Ensure mark rewrite appears strictly BEFORE queue in the output rule! */
    const char *mpos = strstr(rules, "tcp dport 443 meta length <= 128 meta mark set 0x2024");
    const char *qpos = strstr(rules, "queue num 221 bypass");
    assert(mpos != NULL && qpos != NULL && mpos < qpos);

    int dp = -1;
    assert(config_parse_decoy_profile("pq", &dp) == 0 && dp == DECOY_PROFILE_PQ);
    assert(config_parse_decoy_profile("compact", &dp) == 0 && dp == DECOY_PROFILE_COMPACT);
    assert(config_parse_decoy_profile("chrome", &dp) == 0 && dp == DECOY_PROFILE_CHROME);
    assert(config_parse_decoy_profile("invalid", &dp) != 0);

    jcfg.bypass_mark = 0;
    assert(nft_format_relay_rules(&jcfg, AF_INET, "188.114.98.0", rules, sizeof(rules)) == 0);
    assert(strstr(rules, "meta mark 0x51500f accept") != NULL);
    jcfg.bypass_mark = 0x2024u;

    assert(nft_format_relay_rules(&jcfg, AF_INET6, "2606:4700::1", rules, sizeof(rules)) == 0);
    assert(strstr(rules, "ip6 daddr 2606:4700::1") != NULL);
    assert(strstr(rules, "ip6 saddr 2606:4700::1") != NULL);

    /* NFQ rules: hello, handshake, both. */
    cfg.timing = TIMING_HELLO;
    assert(nft_format_rules(&cfg, rules, sizeof(rules)) == 0);
    assert(strstr(rules, "table inet alfredspoof") != NULL);
    assert(strstr(rules, "queue num 220 bypass") != NULL);

    cfg.timing = TIMING_HANDSHAKE;
    assert(nft_format_rules(&cfg, rules, sizeof(rules)) == 0);
    assert(strstr(rules, "hook input") != NULL);
    assert(strstr(rules, "tcp sport") != NULL);

    cfg.timing = TIMING_BOTH;
    assert(nft_format_rules(&cfg, rules, sizeof(rules)) == 0);
    assert(strstr(rules, "tcp flags & (fin | syn | rst | psh) == psh") != NULL);
    assert(strstr(rules, "hook input") != NULL);

    /* Domain filter checks. */
    cfg.timing = TIMING_HELLO;
    cfg.exclude_count = config_parse_domains("*.ir,bank.local", cfg.exclude_sni, MAX_DOMAINS);
    assert(config_sni_allowed(&cfg, "example.com") == 1);
    assert(config_sni_allowed(&cfg, "test.ir") == 0);
    assert(config_sni_allowed(&cfg, "sub.bank.local") == 0);

    cfg.only_count = config_parse_domains("youtube.com,chatgpt.com", cfg.only_sni, MAX_DOMAINS);
    assert(config_sni_allowed(&cfg, "www.youtube.com") == 1);
    assert(config_sni_allowed(&cfg, "wikipedia.org") == 0);
    printf("PASS test_config_json_and_nft_format\n");
}

static void test_relay_state_machine(void) {
    spoof_config_t cfg;
    config_init_defaults(&cfg);
    cfg.mode = MODE_RELAY;
    cfg.tricks = TRICK_PRESEQ;
    cfg.wait_ack = 1;

    spoof_stats_t st;
    memset(&st, 0, sizeof(st));
    relay_table_t rt;
    relay_table_init(&rt, &st);

    relay_slot_t *s = &rt.slots[0];
    s->state = RS_WAIT_SYN;
    s->gen_id = 42;
    s->family = AF_INET;
    inet_pton(AF_INET, "192.0.2.10", s->src_ip);
    inet_pton(AF_INET, "188.114.98.0", s->dst_ip);
    s->sport = 55000;
    s->dport = 443;

    parsed_tcp_t out_pkt, in_pkt;
    memset(&out_pkt, 0, sizeof(out_pkt));
    out_pkt.family = AF_INET;
    memcpy(out_pkt.src_ip, s->src_ip, 4);
    memcpy(out_pkt.dst_ip, s->dst_ip, 4);
    out_pkt.sport = s->sport;
    out_pkt.dport = s->dport;

    memset(&in_pkt, 0, sizeof(in_pkt));
    in_pkt.family = AF_INET;
    memcpy(in_pkt.src_ip, s->dst_ip, 4);
    memcpy(in_pkt.dst_ip, s->src_ip, 4);
    in_pkt.sport = s->dport;
    in_pkt.dport = s->sport;

    relay_action_t act;

    /* 1. Outbound SYN (exercise 32-bit wraparound: 0xFFFFFFFF + 1 == 0) */
    out_pkt.flags = 0x02;
    out_pkt.seq = 0xFFFFFFFFu;
    out_pkt.ack = 0;
    relay_handle_packet_event(&rt, &cfg, NF_INET_LOCAL_OUT, &out_pkt, 1000, &act);
    assert(act.verdict == NF_ACCEPT && s->state == RS_WAIT_SYNACK);

    /* 2. Inbound SYN-ACK */
    in_pkt.flags = 0x12;
    in_pkt.seq = 7000u;
    in_pkt.ack = 0u; /* wrapped syn_seq + 1 */
    relay_handle_packet_event(&rt, &cfg, NF_INET_LOCAL_IN, &in_pkt, 1010, &act);
    assert(act.verdict == NF_ACCEPT && s->state == RS_WAIT_ACK);

    /* 3. Outbound final 3-way ACK -> schedules preseq decoy & waits for dup ACK */
    out_pkt.flags = 0x10;
    out_pkt.seq = 0u;
    out_pkt.ack = 7001u;
    relay_handle_packet_event(&rt, &cfg, NF_INET_LOCAL_OUT, &out_pkt, 1011, &act);
    assert(act.verdict == NF_ACCEPT);
    assert(act.schedule_fake == 1 && act.need_wait_ack == 1 && act.gen_id == 42);
    assert(s->state == RS_WAIT_FAKE_ACK && s->fake_sent == 0);

    /* 4. Premature inbound ACK before fake_sent must be ignored */
    in_pkt.flags = 0x10;
    in_pkt.seq = 7001u;
    in_pkt.ack = 0u;
    relay_handle_packet_event(&rt, &cfg, NF_INET_LOCAL_IN, &in_pkt, 1012, &act);
    assert(act.verdict == NF_ACCEPT && s->state == RS_WAIT_FAKE_ACK);

    /* 5. After fake_sent=1, duplicate ACK triggers NF_DROP + RS_READY + wake */
    s->fake_sent = 1;
    relay_handle_packet_event(&rt, &cfg, NF_INET_LOCAL_IN, &in_pkt, 1050, &act);
    assert(act.verdict == NF_DROP && act.wake_relay == 1);
    assert(s->state == RS_READY && s->fake_acked == 1);
    assert(st.fake_acked == 1 && st.dropped_dupacks == 1);

    /* 6. RST aborts cleanly */
    s->state = RS_WAIT_SYNACK;
    s->fake_sent = 0;
    s->fake_acked = 0;
    in_pkt.flags = 0x04;
    relay_handle_packet_event(&rt, &cfg, NF_INET_LOCAL_IN, &in_pkt, 2000, &act);
    assert(act.verdict == NF_ACCEPT && act.wake_relay == 1);
    assert(s->state == RS_FAILED && st.rst_aborts == 1);

    relay_table_destroy(&rt);
    printf("PASS test_relay_state_machine\n");
}

static void test_flow_cache_and_nfq_pipeline(void) {
    spoof_config_t cfg;
    config_init_defaults(&cfg);
    cfg.exclude_count = config_parse_domains("skip.example", cfg.exclude_sni, MAX_DOMAINS);

    uint8_t hello[512];
    size_t hlen = tls_build_decoy_hello("target.example", hello, sizeof(hello), 320);
    assert(hlen == 320);

    parsed_tcp_t orig;
    memset(&orig, 0, sizeof(orig));
    orig.family = AF_INET;
    orig.orig_ttl = 64;
    inet_pton(AF_INET, "192.0.2.1", orig.src_ip);
    inet_pton(AF_INET, "198.51.100.1", orig.dst_ip);
    orig.sport = 40000;
    orig.dport = 443;
    orig.seq = 10;
    orig.ack = 20;
    orig.has_ts = 1;
    orig.ts_val = 900000;

    uint8_t pkt[1600];
    spoof_params_t sp = { .trick = TRICK_TTL, .ttl = 64 };
    size_t plen = craft_fake_tcp_packet(&orig, hello, hlen, &sp, pkt, sizeof(pkt));

    flow_cache_t fc;
    flow_cache_init(&fc, 30);
    spoof_stats_t st;
    memset(&st, 0, sizeof(st));

    /* Marked packet must be skipped (anti-loop). */
    nfq_process_payload(&cfg, &fc, NULL, pkt, plen, cfg.fwmark, &st);
    assert(st.skipped_mark == 1 && st.tls_hellos == 0);

    /* First real ClientHello is recognized & cached; repeat is skipped. */
    nfq_process_payload(&cfg, &fc, NULL, pkt, plen, 0, &st);
    assert(st.tls_hellos == 1 && st.skipped_flow == 0);
    nfq_process_payload(&cfg, &fc, NULL, pkt, plen, 0, &st);
    assert(st.tls_hellos == 2 && st.skipped_flow == 1);
    printf("PASS test_flow_cache_and_nfq_pipeline\n");
}

static void test_net_bypass_helpers(void) {
    assert(net_is_virtual_iface("lo") == 1);
    assert(net_is_virtual_iface("tun0") == 1);
    assert(net_is_virtual_iface("singbox-tun") == 1);
    assert(net_is_virtual_iface("throne0") == 1);
    assert(net_is_virtual_iface("wg0") == 1);
    assert(net_is_virtual_iface("clash-tun") == 1);
    assert(net_is_virtual_iface("docker0") == 1);
    assert(net_is_virtual_iface("veth12ab") == 1);
    assert(net_is_virtual_iface("wlan0") == 0);
    assert(net_is_virtual_iface("wlp3s0") == 0);
    assert(net_is_virtual_iface("enp4s0") == 0);
    assert(net_is_virtual_iface("eth0") == 0);
    assert(net_is_virtual_iface("ppp0") == 0);

    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &sa4.sin_addr);
    assert(net_is_loopback_addr((const struct sockaddr *)&sa4) == 1);
    inet_pton(AF_INET, "188.114.98.0", &sa4.sin_addr);
    assert(net_is_loopback_addr((const struct sockaddr *)&sa4) == 0);

    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "::1", &sa6.sin6_addr);
    assert(net_is_loopback_addr((const struct sockaddr *)&sa6) == 1);
    inet_pton(AF_INET6, "2606:4700::1", &sa6.sin6_addr);
    assert(net_is_loopback_addr((const struct sockaddr *)&sa6) == 0);

    char ifname[16];
    struct sockaddr_storage src;
    socklen_t src_len = 0;
    assert(net_detect_physical_route(AF_INET, "off", ifname, sizeof(ifname), &src, &src_len) == 1);
    printf("PASS test_net_bypass_helpers\n");
}

int main(void) {
    test_tls_decoy_and_parse();
    test_ipv4_and_ipv6_craft_and_parse();
    test_config_json_and_nft_format();
    test_relay_state_machine();
    test_flow_cache_and_nfq_pipeline();
    test_net_bypass_helpers();
    printf("ALL TESTS PASSED\n");
    return 0;
}
