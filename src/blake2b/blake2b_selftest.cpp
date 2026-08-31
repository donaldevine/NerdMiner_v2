/*
 * blake2b_selftest - see blake2b_selftest.h
 */
#include "blake2b_selftest.h"

#include <Arduino.h>
#include <string.h>

#include "nerd_blake2b.h"
#include "blake2b_pow.h"
#include "blake2b_vectors.h"

static bool check(const char *name, const uint8_t *got, const uint8_t *want, size_t n) {
    if (memcmp(got, want, n) == 0) {
        Serial.printf("[B2B selftest]  ok   %s\n", name);
        return true;
    }
    Serial.printf("[B2B selftest]  FAIL %s\n            got : ", name);
    for (size_t i = 0; i < n; ++i) Serial.printf("%02x", got[i]);
    Serial.print("\n            want: ");
    for (size_t i = 0; i < n; ++i) Serial.printf("%02x", want[i]);
    Serial.println();
    return false;
}

bool blake2b_selftest_run(void) {
    bool ok = true;
    uint8_t buf[64];

    /* 1. BLAKE2b core - RFC 7693 */
    nerd_blake2b(buf, 64, "abc", 3);
    ok &= check("BLAKE2b-512(\"abc\")", buf, TV_B2B512_ABC, 64);
    nerd_blake2b_256(buf, "abc", 3);
    ok &= check("BLAKE2b-256(\"abc\")", buf, TV_B2B256_ABC, 32);

    /* 2. incremental API matches one-shot */
    {
        nerd_blake2b_state S;
        nerd_blake2b_init(&S, 32);
        nerd_blake2b_update(&S, "a", 1);
        nerd_blake2b_update(&S, "b", 1);
        nerd_blake2b_update(&S, "c", 1);
        nerd_blake2b_final(&S, buf, 32);
        ok &= check("BLAKE2b-256 incremental", buf, TV_B2B256_ABC, 32);
    }

    /* 3. commitment / sia_prevhash (SHA-256 tagged-hash chain, audit path) */
    b2b_sia_prevhash(TV_PREVHASH_INTERNAL_BE, buf);
    ok &= check("sia_prevhash", buf, TV_SIA_PREVHASH, 32);

    {
        uint8_t comm[32];
        static const uint8_t zeros16[16] = {0};
        static const uint8_t zeros32[32] = {0};
        b2b_header_commitment(0x20000000u, TV_PREVHASH_INTERNAL_BE, 961640,
                              TV_MERKLE_ROOT, 0x66D0F0F0u, 0x17034219u, 1, 0, 0,
                              zeros16, zeros32, comm);
        ok &= check("header_commitment", comm, TV_COMMITMENT, 32);
        /* the gateway ships commitment as coinb1[3..35] */
        ok &= check("commitment == coinb1[3..35]", TV_COINB1 + 3, TV_COMMITMENT, 32);
    }

    /* 4. work_root -> work -> pow_hash (the actual mining path) */
    {
        uint8_t root[32], work[80], h[32];
        b2b_work_root(TV_COMMITMENT, TV_EN12, root);
        ok &= check("work_root", root, TV_WORKROOT, 32);

        b2b_build_work(TV_SIA_PREVHASH, TV_NONCE8, TV_NTIME8, root, work);
        ok &= check("build_work", work, TV_WORK80, 80);

        b2b_pow_hash(work, h);
        ok &= check("pow_hash", h, TV_POWHASH_BE, 32);

        b2b_pow_hash_nonce(TV_SIA_PREVHASH, root, TV_NONCE8, TV_NTIME8, h);
        ok &= check("pow_hash_nonce", h, TV_POWHASH_BE, 32);
    }

    /* 5. targets */
    {
        uint8_t t[32];
        b2b_target_from_nbits(0x1d00ffffu, t);
        ok &= check("target_from_nbits(1d00ffff)", t, TV_TGT_NBITS_1d00ffff, 32);
        b2b_share_target_from_diff(65536, t);
        ok &= check("share_target_from_diff(65536)", t, TV_TGT_DIFF_65536, 32);
    }

    Serial.printf("[B2B selftest]  %s\n", ok ? "ALL PASSED" : "*** FAILURES ***");
    return ok;
}
