/*
 * stratum_blake2b - Sia-style Stratum v1 client for the btc-blake2b hard fork,
 * as served by the innerhat-dev/datum_gateway fork.  See docs/BLAKE2B_MINING.md.
 */
#ifndef STRATUM_BLAKE2B_H_
#define STRATUM_BLAKE2B_H_

#include <Arduino.h>
#include <WiFi.h>
#include <stdint.h>

typedef enum {
    B2B_STRATUM_UNKNOWN,
    B2B_STRATUM_PARSE_ERROR,
    B2B_STRATUM_NOTIFY,
    B2B_STRATUM_SET_DIFFICULTY,
    B2B_STRATUM_RESULT_OK,      // {"result":true,...} / {"error":null,...}
    B2B_STRATUM_RESULT_ERROR,   // {"error":[...]}
} b2b_stratum_method;

typedef struct {
    uint8_t  extranonce1[8];    // raw bytes decoded from the subscribe hex
    int      extranonce1_len;   // expected 4
    int      extranonce2_size;  // expected 8
} b2b_subscribe;

typedef struct {
    char     job_id[20];        // wire job id, echoed verbatim in submit
    uint8_t  sia_prevhash[32];  // notify param 1, used directly as work[0..32]
    uint8_t  commitment[32];    // coinb1[3..35]
    uint8_t  ntime8[8];         // notify param 7 (time_offset | curtime), echoed
    uint32_t version;           // notify param 5 (informational)
    uint32_t nbits;             // notify param 6 (network target)
    bool     clean_jobs;
    bool     valid;
} b2b_job;

bool b2b_stratum_subscribe(WiFiClient& client, b2b_subscribe& sub);
bool b2b_stratum_authorize(WiFiClient& client, const char* user, const char* pass);
bool b2b_stratum_suggest_difficulty(WiFiClient& client, uint64_t diff);

/* Classify a received JSON line. On NOTIFY/SET_DIFFICULTY the out params are filled. */
b2b_stratum_method b2b_stratum_parse(const String& line, b2b_job& job,
                                     uint64_t& difficulty, unsigned long& msg_id);

/* mining.submit  [worker, job_id, extranonce2(16hex), ntime8(16hex), nonce8(16hex)] */
bool b2b_stratum_submit(WiFiClient& client, const char* worker, const char* job_id,
                        const char* extranonce2_hex, const uint8_t ntime8[8],
                        const uint8_t nonce8[8], unsigned long& submit_id);

#endif /* STRATUM_BLAKE2B_H_ */
