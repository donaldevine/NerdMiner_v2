/*
 * stratum_blake2b - see stratum_blake2b.h and docs/BLAKE2B_MINING.md
 */
#include "stratum_blake2b.h"

#include <ArduinoJson.h>
#include <string.h>

#include "../version.h"

static unsigned long s_id = 1;
static unsigned long next_id() { return (s_id == ULONG_MAX) ? (s_id = 1) : ++s_id; }

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* decode exactly out_len bytes from hex; returns false on short/invalid input */
static bool hex2bin(const char* hex, size_t out_len, uint8_t* out) {
    if (!hex) return false;
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hexval(hex[i * 2]);
        int lo = hexval(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void bin2hex(const uint8_t* in, size_t len, char* out) {
    static const char* d = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = d[in[i] >> 4];
        out[i * 2 + 1] = d[in[i] & 0xF];
    }
    out[len * 2] = 0;
}

bool b2b_stratum_subscribe(WiFiClient& client, b2b_subscribe& sub) {
    char payload[192];
    s_id = 1;
    snprintf(payload, sizeof(payload),
             "{\"id\":%lu,\"method\":\"mining.subscribe\",\"params\":[\"NerdMinerB2B/%s\"]}\n",
             s_id, CURRENT_VERSION);
    Serial.printf("[B2B] ==> mining.subscribe\n  %s", payload);
    client.print(payload);
    vTaskDelay(200 / portTICK_PERIOD_MS);

    String line = client.readStringUntil('\n');
    line.trim();
    if (line.isEmpty()) { Serial.println("[B2B] subscribe: empty reply"); return false; }
    Serial.print("  <= "); Serial.println(line);

    StaticJsonDocument<512> doc;
    if (deserializeJson(doc, line)) return false;
    if (!doc.containsKey("result") || doc["result"].isNull()) return false;

    const char* en1 = doc["result"][1];
    int en2sz = doc["result"][2] | 0;
    if (!en1) return false;

    size_t en1_hexlen = strlen(en1);
    if (en1_hexlen == 0 || en1_hexlen > 16 || (en1_hexlen & 1)) return false;
    sub.extranonce1_len = (int)(en1_hexlen / 2);
    if (!hex2bin(en1, sub.extranonce1_len, sub.extranonce1)) return false;
    sub.extranonce2_size = en2sz;

    Serial.printf("[B2B] extranonce1=%s (%d B), extranonce2_size=%d\n",
                  en1, sub.extranonce1_len, sub.extranonce2_size);

    if (sub.extranonce1_len != 4)
        Serial.printf("[B2B] WARNING: expected 4-byte extranonce1, got %d\n", sub.extranonce1_len);
    if (sub.extranonce2_size != 8)
        Serial.printf("[B2B] WARNING: expected extranonce2_size 8, got %d\n", sub.extranonce2_size);
    return true;
}

bool b2b_stratum_authorize(WiFiClient& client, const char* user, const char* pass) {
    char payload[256];
    snprintf(payload, sizeof(payload),
             "{\"id\":%lu,\"method\":\"mining.authorize\",\"params\":[\"%s\",\"%s\"]}\n",
             next_id(), user, pass);
    Serial.printf("[B2B] ==> mining.authorize\n  %s", payload);
    client.print(payload);
    vTaskDelay(200 / portTICK_PERIOD_MS);
    return true;
}

bool b2b_stratum_suggest_difficulty(WiFiClient& client, uint64_t diff) {
    char payload[128];
    // difficulty is a small integer here; 32-bit formatting is safe and avoids
    // newlib-nano %llu gaps on the ESP32 classic.
    unsigned long d = (diff > 0xFFFFFFFFUL) ? 0xFFFFFFFFUL : (unsigned long)diff;
    snprintf(payload, sizeof(payload),
             "{\"id\":%lu,\"method\":\"mining.suggest_difficulty\",\"params\":[%lu]}\n",
             next_id(), d);
    Serial.printf("[B2B] ==> mining.suggest_difficulty %lu\n", d);
    return client.print(payload) > 0;
}

static bool parse_notify(JsonArray p, b2b_job& job) {
    if (p.size() < 9) return false;

    const char* job_id  = p[0];
    const char* prevh   = p[1];   // 64 hex  (already sia_prevhash)
    const char* coinb1  = p[2];   // 78 hex  (000000 | commitment | 00000000)
    const char* coinb2  = p[3];   // "" for a BLAKE2b job
    const char* version = p[5];
    const char* nbits   = p[6];
    const char* ntime   = p[7];   // 16 hex  (time_offset | curtime)
    if (!job_id || !prevh || !coinb1 || !version || !nbits || !ntime) return false;

    // A BLAKE2b (header-v2) job has an empty coinb2 and no merkle branches; a
    // SHA-256d job does not. Reject the latter - this client cannot mine it and
    // its prevhash is in a different (word-swapped) order.
    if (coinb2 && coinb2[0] != '\0') {
        Serial.println("[B2B] ignoring non-BLAKE2b job (gateway not on the fork?)");
        return false;
    }
    if (strlen(prevh) != 64) return false;

    if (strlen(job_id) >= sizeof(job.job_id)) return false;
    strcpy(job.job_id, job_id);

    if (!hex2bin(prevh, 32, job.sia_prevhash)) return false;

    if (strlen(coinb1) < 2 * 35) return false;       // need at least [3..35]
    if (!hex2bin(coinb1 + 6, 32, job.commitment)) return false;   // bytes 3..35

    if (!hex2bin(ntime, 8, job.ntime8)) return false;

    job.version     = (uint32_t)strtoul(version, nullptr, 16);
    job.nbits       = (uint32_t)strtoul(nbits, nullptr, 16);
    job.clean_jobs  = p[8].as<bool>();
    job.valid       = true;
    return true;
}

b2b_stratum_method b2b_stratum_parse(const String& line, b2b_job& job,
                                     uint64_t& difficulty, unsigned long& msg_id) {
    String l = line; l.trim();
    if (l.isEmpty()) return B2B_STRATUM_PARSE_ERROR;

    StaticJsonDocument<2048> doc;
    if (deserializeJson(doc, l)) return B2B_STRATUM_PARSE_ERROR;

    msg_id = doc["id"] | 0UL;

    if (!doc.containsKey("method") || doc["method"].isNull()) {
        if (doc.containsKey("error") && !doc["error"].isNull())
            return B2B_STRATUM_RESULT_ERROR;
        return B2B_STRATUM_RESULT_OK;
    }

    const char* method = doc["method"];
    if (!method) return B2B_STRATUM_UNKNOWN;

    if (!strcmp(method, "mining.notify")) {
        return parse_notify(doc["params"].as<JsonArray>(), job)
                   ? B2B_STRATUM_NOTIFY : B2B_STRATUM_PARSE_ERROR;
    }
    if (!strcmp(method, "mining.set_difficulty")) {
        double d = doc["params"][0].as<double>();
        difficulty = (d >= 1.0) ? (uint64_t)d : 0;
        return (difficulty > 0) ? B2B_STRATUM_SET_DIFFICULTY : B2B_STRATUM_PARSE_ERROR;
    }
    if (!strcmp(method, "mining.set_version_mask") || !strcmp(method, "client.show_message"))
        return B2B_STRATUM_UNKNOWN;

    return B2B_STRATUM_UNKNOWN;
}

bool b2b_stratum_submit(WiFiClient& client, const char* worker, const char* job_id,
                        const char* extranonce2_hex, const uint8_t ntime8[8],
                        const uint8_t nonce8[8], unsigned long& submit_id) {
    char ntime_hex[17], nonce_hex[17], payload[320];
    bin2hex(ntime8, 8, ntime_hex);
    bin2hex(nonce8, 8, nonce_hex);
    submit_id = next_id();
    snprintf(payload, sizeof(payload),
             "{\"id\":%lu,\"method\":\"mining.submit\",\"params\":[\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"]}\n",
             submit_id, worker, job_id, extranonce2_hex, ntime_hex, nonce_hex);
    Serial.printf("[B2B] ==> mining.submit\n  %s", payload);
    return client.print(payload) > 0;
}
