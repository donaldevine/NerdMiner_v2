/*
 * blake2b_pow - see blake2b_pow.h
 */
#include "blake2b_pow.h"
#include "nerd_blake2b.h"

#include <math.h>
#include <string.h>

#include "mbedtls/sha256.h"

/* ---- hot path -------------------------------------------------------- */

void b2b_work_root(const uint8_t commitment[32], const uint8_t extranonce12[12],
                   uint8_t root[32]) {
    uint8_t leaf[52];
    memset(leaf, 0, sizeof(leaf));
    /* leaf = 00000000 | commitment(32) | 00000000 | extranonce(12) */
    memcpy(leaf + 4, commitment, 32);
    memcpy(leaf + 40, extranonce12, 12);
    nerd_blake2b_256(root, leaf, sizeof(leaf));
}

void b2b_build_work(const uint8_t sia_prevhash[32], const uint8_t nonce8[8],
                    const uint8_t ntime8[8], const uint8_t root[32],
                    uint8_t work[80]) {
    memcpy(work + 0, sia_prevhash, 32);
    memcpy(work + 32, nonce8, 8);
    memcpy(work + 40, ntime8, 8);
    memcpy(work + 48, root, 32);
}

void b2b_pow_hash(const uint8_t work[80], uint8_t pow_hash_be[32]) {
    nerd_blake2b_256(pow_hash_be, work, 80);
}

void b2b_pow_hash_nonce(const uint8_t sia_prevhash[32], const uint8_t root[32],
                        const uint8_t nonce8[8], const uint8_t ntime8[8],
                        uint8_t pow_hash_be[32]) {
    uint8_t work[80];
    b2b_build_work(sia_prevhash, nonce8, ntime8, root, work);
    nerd_blake2b_256(pow_hash_be, work, 80);
}

/* ---- targets / difficulty ------------------------------------------- */

static void shr_be(uint8_t v[32], unsigned bits) {
    unsigned byte_shift = bits >> 3;
    unsigned bit_shift = bits & 7;
    if (byte_shift) {
        for (int i = 31; i >= 0; --i)
            v[i] = (i >= (int)byte_shift) ? v[i - byte_shift] : 0;
    }
    if (bit_shift) {
        uint8_t carry = 0;
        for (int i = 0; i < 32; ++i) {
            uint8_t nc = (uint8_t)(v[i] << (8 - bit_shift));
            v[i] = (uint8_t)((v[i] >> bit_shift) | carry);
            carry = nc;
        }
    }
}

static unsigned floor_pot_u64(uint64_t n) {
    unsigned b = 0;
    if (n == 0) return 0;
    while (n >>= 1) ++b;
    return b; /* index of highest set bit */
}

void b2b_share_target_from_diff(uint64_t diff, uint8_t target_be[32]) {
    /* (2^224 - 1) big-endian = 4 zero bytes then 28 * 0xFF */
    memset(target_be, 0, 4);
    memset(target_be + 4, 0xFF, 28);
    unsigned bits = floor_pot_u64(diff);
    if (bits >= 224) {          /* mirror datum_blake2b_share_target guard */
        memset(target_be, 0, 32);
        return;
    }
    shr_be(target_be, bits);
}

void b2b_target_from_nbits(uint32_t nbits, uint8_t target_be[32]) {
    memset(target_be, 0, 32);
    uint32_t exp = nbits >> 24;
    uint32_t mant = nbits & 0x007fffff;
    uint8_t m[3] = { (uint8_t)(mant >> 16), (uint8_t)(mant >> 8), (uint8_t)mant };
    if (exp <= 3) {
        uint32_t rsh = 8 * (3 - exp);
        uint32_t val = mant >> rsh;
        target_be[29] = (uint8_t)(val >> 16);
        target_be[30] = (uint8_t)(val >> 8);
        target_be[31] = (uint8_t)val;
        return;
    }
    int pos = 32 - (int)exp; /* offset of the most-significant mantissa byte */
    for (int i = 0; i < 3; ++i) {
        int p = pos + i;
        if (p >= 0 && p < 32) target_be[p] = m[i];
    }
}

int b2b_hash_cmp_target(const uint8_t hash_be[32], const uint8_t target_be[32]) {
    return memcmp(hash_be, target_be, 32);
}

double b2b_share_difficulty(const uint8_t pow_hash_be[32]) {
    double h = 0.0;
    for (int i = 0; i < 32; ++i) h = h * 256.0 + (double)pow_hash_be[i];
    if (h <= 0.0) return INFINITY;
    return ldexp(1.0, 224) / h; /* 2^224 / hashvalue */
}

/* ---- verification helpers (SHA-256) -------------------------------- */

static void sha256(const uint8_t *d, size_t n, uint8_t out[32]) {
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts_ret(&c, 0);
    mbedtls_sha256_update_ret(&c, d, n);
    mbedtls_sha256_finish_ret(&c, out);
    mbedtls_sha256_free(&c);
}

void b2b_sha256_tagged(const char *tag, const uint8_t *data, size_t len,
                       uint8_t out[32]) {
    uint8_t t[32];
    sha256((const uint8_t *)tag, strlen(tag), t);
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts_ret(&c, 0);
    mbedtls_sha256_update_ret(&c, t, 32);
    mbedtls_sha256_update_ret(&c, t, 32);
    if (data && len) mbedtls_sha256_update_ret(&c, data, len);
    mbedtls_sha256_finish_ret(&c, out);
    mbedtls_sha256_free(&c);
}

static void rev32(const uint8_t in[32], uint8_t out[32]) {
    for (int i = 0; i < 32; ++i) out[i] = in[31 - i];
}

static void put_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

void b2b_sia_prevhash(const uint8_t prevhash_internal_be[32], uint8_t out[32]) {
    uint8_t ordered[32];
    rev32(prevhash_internal_be, ordered);
    b2b_sha256_tagged("Bitcoin prevblock header, hashed", ordered, 32, out);
    memset(out, 0, 6);
}

void b2b_header_commitment(uint32_t version, const uint8_t prevhash_internal_be[32],
                           uint32_t height, const uint8_t merkle_root[32],
                           uint32_t time_on_wire, uint32_t nbits, uint32_t txcount,
                           uint8_t flags, uint8_t xor_key_mask_clear_bits,
                           const uint8_t xor_key16[16], const uint8_t rhs32[32],
                           uint8_t commitment[32]) {
    uint8_t xor_key_hash[32];
    b2b_sha256_tagged("Bitcoin block hash PoW XOR key", xor_key16, 16, xor_key_hash);

    uint8_t h1[119];
    int o = 0;
    put_u32le(h1 + o, version | 0x80000000u); o += 4;
    rev32(prevhash_internal_be, h1 + o);      o += 32;
    put_u32le(h1 + o, height);                o += 4;
    memcpy(h1 + o, merkle_root, 32);          o += 32;
    put_u32le(h1 + o, time_on_wire);          o += 4;
    h1[o++] = 0;
    put_u32le(h1 + o, nbits);                 o += 4;
    put_u32le(h1 + o, txcount);               o += 4;
    h1[o++] = flags;
    h1[o++] = xor_key_mask_clear_bits;
    memcpy(h1 + o, xor_key_hash, 32);         o += 32;
    /* o == 119 */

    uint8_t h1_hash[32];
    b2b_sha256_tagged("Bitcoin block header 1", h1, sizeof(h1), h1_hash);

    uint8_t h2[96];
    memcpy(h2, h1_hash, 32);
    memset(h2 + 32, 0, 32);
    memcpy(h2 + 64, rhs32, 32);
    b2b_sha256_tagged("Merge-mining hook", h2, sizeof(h2), commitment);
}
