#ifndef ALFREDSPOOF_TLS_CRAFT_H
#define ALFREDSPOOF_TLS_CRAFT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int is_client_hello;
    size_t sni_offset;
    size_t sni_len;
    char sni_host[256];
} tls_hello_info_t;

void spoof_random_bytes(uint8_t *buf, size_t len);
const char *spoof_pick_default_sni(void);
int tls_parse_client_hello(const uint8_t *buf, size_t len, tls_hello_info_t *info);

/* Builds a realistic Chrome/BoringSSL TLS 1.3 decoy ClientHello.
 * If target_len == 0, emits a natural browser-sized ClientHello (~220-260 B).
 * If target_len > 0, pads via RFC 7685 to match target_len exactly (or returns 0 if impossible). */
size_t tls_build_decoy_hello(const char *fake_sni, uint8_t *out, size_t out_cap, size_t target_len);

#endif
