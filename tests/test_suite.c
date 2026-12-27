#include "../src/config.h"
#include "../src/flow_cache.h"
#include "../src/nfq.h"
#include "../src/packet_craft.h"
#include "../src/tls_craft.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static void test_tls_decoy_and_parse(void) {
    uint8_t buf[1600];
    size_t natural = tls_build_decoy_hello("www.cloudflare.com", buf, sizeof(buf), 0);
    assert(natural >= 180 && natural <= 400);

    tls_hello_info_t info;
    assert(tls_parse_client_hello(buf, natural, &info) == 1);
    assert(info.is_client_hello == 1);
    assert(strcmp(info.sni_host, "www.cloudflare.com") == 0);

    size_t exact = tls_build_decoy_hello("cdn.jsdelivr.net", buf, sizeof(buf), 517);
    assert(exact == 517);
    assert(tls_parse_client_hello(buf, exact, &info) == 1);
    assert(strcmp(info.sni_host, "cdn.jsdelivr.net") == 0);
    printf("PASS test_tls_decoy_and_parse\n");
}

static void test_ipv4_and_ipv6_craft_and_parse(void) {
    uint8_t hello[600];
    size_t hlen = tls_build_decoy_hello("blocked.example.com", hello, sizeof(hello), 320);
    assert(hlen == 320);

    /* Craft an IPv4 base packet with TCP Timestamp option. */
    parsed_tcp_t orig4;
    memset(&orig4, 0, sizeof(orig4));
    orig4.family = AF_INET;
    orig4.orig_ttl = 64;
    inet_pton(AF_INET, "192.0.2.10", orig4.src_ip);
    inet_pton(AF_INET, "198.51.100.20", orig4.dst_ip);
    orig4.sport = 45678;
    orig4.dport = 443;
    orig4.seq = 100000;
    orig4.ack = 500000;
    orig4.window = 502;
    orig4.has_ts = 1;
    orig4.ts_val = 900000;
    orig4.ts_ecr = 700000;

    uint8_t fake_pkt[1600];
    spoof_params_t sp = { .trick = TRICK_BADTS, .ttl = 6, .seq_offset = -10000, .ts_delta = 600000, .ack_delta = 66000 };
    size_t flen = craft_fake_tcp_packet(&orig4, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(flen == 20 + 32 + hlen);
    assert(inet_checksum(fake_pkt, 20) == 0); /* valid IPv4 header checksum */

    parsed_tcp_t parsed4;
    assert(parse_tcp_packet(fake_pkt, flen, &parsed4) == 0);
    assert(parsed4.family == AF_INET);
    assert(parsed4.sport == 45678 && parsed4.dport == 443);
    assert(parsed4.seq == orig4.seq);
    assert(parsed4.has_ts == 1 && parsed4.ts_val == orig4.ts_val - 600000);
    assert(parsed4.payload_len == hlen);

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

    /* IPv6 packet crafting & parsing round-trip. */
    parsed_tcp_t orig6 = orig4;
    orig6.family = AF_INET6;
    inet_pton(AF_INET6, "2001:db8::1", orig6.src_ip);
    inet_pton(AF_INET6, "2606:4700:4700::1111", orig6.dst_ip);
    sp.trick = TRICK_TTL;
    sp.ttl = 7;
    size_t len6 = craft_fake_tcp_packet(&orig6, hello, hlen, &sp, fake_pkt, sizeof(fake_pkt));
    assert(len6 == 40 + 32 + hlen);
    parsed_tcp_t parsed6;
    assert(parse_tcp_packet(fake_pkt, len6, &parsed6) == 0);
    assert(parsed6.family == AF_INET6);
    assert(parsed6.orig_ttl == 7);
    assert(parsed6.has_ts == 1 && parsed6.ts_val == orig6.ts_val);
    assert(memcmp(parsed6.dst_ip, orig6.dst_ip, 16) == 0);
    assert(parsed6.payload_len == hlen);
    printf("PASS test_ipv4_and_ipv6_craft_and_parse\n");
}

static void test_config_and_nft_format(void) {
    spoof_config_t cfg;
    config_init_defaults(&cfg);

    uint32_t mask = 0;
    assert(config_parse_tricks("badts,ttl,badseq", &mask) == 0);
    assert(mask == (TRICK_BADTS | TRICK_TTL | TRICK_BADSEQ));
    assert(config_parse_tricks("bogus", &mask) != 0);

    cfg.exclude_count = config_parse_domains("*.ir,bank.local", cfg.exclude_sni, MAX_DOMAINS);
    assert(config_sni_allowed(&cfg, "example.com") == 1);
    assert(config_sni_allowed(&cfg, "test.ir") == 0);
    assert(config_sni_allowed(&cfg, "sub.bank.local") == 0);

    cfg.only_count = config_parse_domains("youtube.com,chatgpt.com", cfg.only_sni, MAX_DOMAINS);
    assert(config_sni_allowed(&cfg, "www.youtube.com") == 1);
    assert(config_sni_allowed(&cfg, "wikipedia.org") == 0);

    char rules[2048];
    assert(nft_format_rules(&cfg, rules, sizeof(rules)) == 0);
    assert(strstr(rules, "table inet alfredspoof") != NULL);
    assert(strstr(rules, "meta mark 0x51500f accept") != NULL);
    assert(strstr(rules, "queue num 220 bypass") != NULL);
    printf("PASS test_config_and_nft_format\n");
}

static void test_flow_cache_and_nfq_pipeline(void) {
    spoof_config_t cfg;
    config_init_defaults(&cfg);
    cfg.exclude_count = config_parse_domains("skip.example", cfg.exclude_sni, MAX_DOMAINS);

    uint8_t hello[512];
    size_t hlen = tls_build_decoy_hello("target.example", hello, sizeof(hello), 280);
    assert(hlen == 280);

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

int main(void) {
    test_tls_decoy_and_parse();
    test_ipv4_and_ipv6_craft_and_parse();
    test_config_and_nft_format();
    test_flow_cache_and_nfq_pipeline();
    printf("ALL TESTS PASSED\n");
    return 0;
}
