/*
 * nerd_blake2b - minimal standard BLAKE2b for the NerdMiner BLAKE2b-PoW backend.
 *
 * Standard BLAKE2b (RFC 7693), no key / salt / personalisation. This matches
 * Bitcoin Knots' blake2b_nokey() and libsodium crypto_generichash_blake2b()
 * with a NULL key, which is what the btc-blake2b consensus / datum_gateway use.
 *
 * Reference implementation derived from the public-domain BLAKE2 reference code
 * (Samuel Neves, CC0 / OpenSSL / Apache-2.0).
 */
#ifndef NERD_BLAKE2B_H_
#define NERD_BLAKE2B_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NERD_BLAKE2B_BLOCKBYTES 128
#define NERD_BLAKE2B_OUTBYTES   64

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint64_t f[2];
    uint8_t  buf[NERD_BLAKE2B_BLOCKBYTES];
    size_t   buflen;
    size_t   outlen;
} nerd_blake2b_state;

/* Incremental API */
int nerd_blake2b_init(nerd_blake2b_state *S, size_t outlen);
int nerd_blake2b_update(nerd_blake2b_state *S, const void *in, size_t inlen);
int nerd_blake2b_final(nerd_blake2b_state *S, void *out, size_t outlen);

/* One-shot: out = BLAKE2b(in), digest length outlen (<= 64), no key. */
int nerd_blake2b(void *out, size_t outlen, const void *in, size_t inlen);

/* Convenience: 32-byte digest (BLAKE2b-256), returns 0 on success. */
int nerd_blake2b_256(uint8_t out[32], const void *in, size_t inlen);

#ifdef __cplusplus
}
#endif

#endif /* NERD_BLAKE2B_H_ */
