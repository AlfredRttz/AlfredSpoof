#ifndef ALFREDSPOOF_TLS_CRAFT_H
#define ALFREDSPOOF_TLS_CRAFT_H

#include <stddef.h>
#include <stdint.h>

#define DECOY_PROFILE_CHROME  0
#define DECOY_PROFILE_PQ      1
#define DECOY_PROFILE_COMPACT 2

typedef struct {
    int is_client_hello;
    size_t sni_offset;
    size_t sni_len;
    char sni_host[256];
} tls_hello_info_t;

void spoof_random_bytes(uint8_t *buf, size_t len);
const char *spoof_pick_default_sni(void);
/* Picks one host from a comma-separated list (or built-in CDN pool if empty). */
void spoof_pick_sni(const char *sni_spec, char *out, size_t out_cap);

int tls_parse_client_hello(const uint8_t *buf, size_t len, tls_hello_info_t *info);

/* Builds a realistic Chrome 131+ TLS 1.3 decoy ClientHello.
 * `profile`: DECOY_PROFILE_CHROME (517B), DECOY_PROFILE_PQ (~1800B X25519MLKEM768),
 * or DECOY_PROFILE_COMPACT (~190B).
 * If `target_len > 0`, pads via RFC 7685 to match `target_len` exactly. */
size_t tls_build_decoy_hello_ex(
    const char *fake_sni,
    int profile,
    uint8_t *out,
    size_t out_cap,
    size_t target_len
);

/* Convenience wrapper using DECOY_PROFILE_CHROME. */
size_t tls_build_decoy_hello(const char *fake_sni, uint8_t *out, size_t out_cap, size_t target_len);

#endif
