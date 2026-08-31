/*
 * blake2b_pow - proof-of-work helpers for the btc-blake2b hard fork
 * (Knots "pow_hf_blake2b" / BIP-110-inspired), as mined over Sia-style
 * Stratum v1 served by the innerhat-dev/datum_gateway fork.
 *
 * The miner only ever hashes an 80-byte "work" buffer with a single
 * BLAKE2b-256.  All of the 164-byte header-v2 assembly and every SHA-256
 * tagged hash (prevhash masking, H1/H2 commitment) is done gateway-side and
 * delivered, already computed, inside mining.notify:
 *
 *     params[1] "prevhash"  = sia_prevhash  -> work[0..32]   (32 bytes, hex)
 *     params[2] "coinb1"    = 000000 | commitment(32) | 00000000   (39 bytes)
 *     params[7] "ntime"     = time_offset(4 LE) | curtime(4 LE)     (8 bytes)
 *
 * Per-share the miner picks an 8-byte extranonce2, forms the 12-byte hasher
 * extranonce  <extranonce1 bytes (4)> | <extranonce2 (8)>, computes the
 * work_root once, then rolls the 8-byte nonce field:
 *
 *     work[ 0..32] = sia_prevhash
 *     work[32..40] = nonce8        (nNonce | m_nonce2, miner rolls freely)
 *     work[40..48] = ntime8        (echo the notify value unchanged)
 *     work[48..80] = work_root = BLAKE2b256( 00000000 | commitment(32) |
 *                                            00000000 | extranonce(12) )
 *
 *     pow_hash    = BLAKE2b256(work)          // 32 bytes
 *     accepted if reverse(pow_hash) <= target // i.e. pow_hash as a big-endian
 *                                             //      number <= target
 *
 * See docs/BLAKE2B_MINING.md and tools/blake2b_pow_ref.py for the derivation.
 */
#ifndef BLAKE2B_POW_H_
#define BLAKE2B_POW_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- hot path (BLAKE2b only) ------------------------------------------- */

/* work_root = BLAKE2b256( 4*0x00 | commitment(32) | 4*0x00 | extranonce(12) )
 * extranonce12 = extranonce1(4 raw bytes) | extranonce2(8 bytes). */
void b2b_work_root(const uint8_t commitment[32], const uint8_t extranonce12[12],
                   uint8_t root[32]);

/* Assemble the 80-byte work buffer. */
void b2b_build_work(const uint8_t sia_prevhash[32], const uint8_t nonce8[8],
                    const uint8_t ntime8[8], const uint8_t root[32],
                    uint8_t work[80]);

/* pow_hash_be = BLAKE2b256(work), to be read as a big-endian 256-bit number.
 * (datum_blake2b_pow_hash_le() stores the byte-reverse of this; comparing that
 *  as little-endian is identical to comparing this as big-endian.) */
void b2b_pow_hash(const uint8_t work[80], uint8_t pow_hash_be[32]);

/* Convenience: build work for nonce/ntime and hash in one call. */
void b2b_pow_hash_nonce(const uint8_t sia_prevhash[32], const uint8_t root[32],
                        const uint8_t nonce8[8], const uint8_t ntime8[8],
                        uint8_t pow_hash_be[32]);

/* ---- targets / difficulty -------------------------------------------- */

/* Share target for a gateway mining.set_difficulty integer D:
 *     (2^224 - 1) >> floor(log2(D))                 (big-endian 32 bytes) */
void b2b_share_target_from_diff(uint64_t diff, uint8_t target_be[32]);

/* Network/block target from compact nBits (big-endian 32 bytes). */
void b2b_target_from_nbits(uint32_t nbits, uint8_t target_be[32]);

/* <= 0 : hash_be is an acceptable solution for target_be. */
int  b2b_hash_cmp_target(const uint8_t hash_be[32], const uint8_t target_be[32]);

/* Approximate, monotone share difficulty for display:  2^224 / hashvalue. */
double b2b_share_difficulty(const uint8_t pow_hash_be[32]);

/* ---- verification helpers (SHA-256, not on the hot path) ------------- */

/* SHA256( t | t | data ) with t = SHA256(tag).  (Knots TaggedHash.) */
void b2b_sha256_tagged(const char *tag, const uint8_t *data, size_t len,
                       uint8_t out[32]);

/* sia_prevhash = zero-first-6-bytes( tagged("Bitcoin prevblock header, hashed",
 *                                            reverse32(prevhash_internal_be)) )
 * The gateway already sends this in notify; used only for self-test / audit. */
void b2b_sia_prevhash(const uint8_t prevhash_internal_be[32], uint8_t out[32]);

/* Full H1/H2 commitment (Knots CBlockHeader::GetHash), for self-test / audit.
 * xor_key16 is all-zero and rhs32 all-zero in the normal pooled case. */
void b2b_header_commitment(uint32_t version, const uint8_t prevhash_internal_be[32],
                           uint32_t height, const uint8_t merkle_root[32],
                           uint32_t time_on_wire, uint32_t nbits, uint32_t txcount,
                           uint8_t flags, uint8_t xor_key_mask_clear_bits,
                           const uint8_t xor_key16[16], const uint8_t rhs32[32],
                           uint8_t commitment[32]);

#ifdef __cplusplus
}
#endif

#endif /* BLAKE2B_POW_H_ */
