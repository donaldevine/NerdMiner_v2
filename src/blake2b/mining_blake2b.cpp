/*
 * mining_blake2b - stratum + hashing tasks for the btc-blake2b hard fork.
 * See docs/BLAKE2B_MINING.md.
 *
 * Mirrors the structure of mining.cpp (a stratum task that owns the socket and
 * publishes work, plus N hashing tasks that report results) but for the
 * Sia-style BLAKE2b protocol served by the datum_gateway fork.
 */
#include <Arduino.h>
#include <WiFi.h>
#include <esp_task_wdt.h>
#include <list>
#include <mutex>
#include <string.h>

#include "mining_blake2b.h"
#include "stratum_blake2b.h"
#include "blake2b_pow.h"
#include "blake2b_selftest.h"
#include "../mining.h"
#include "../monitor.h"
#include "../timeconst.h"
#include "../drivers/storage/storage.h"

// ---- stats shared with monitor.cpp / mining.cpp -----------------------
extern uint32_t templates;
extern uint32_t hashes;
extern uint32_t Mhashes;
extern volatile uint32_t shares;
extern volatile uint32_t valids;
extern double best_diff;
extern monitor_data mMonitor;
extern TSettings Settings;

// The gateway's mining.set_difficulty is an integer D; share target is
// (2^224 - 1) >> floor(log2 D), i.e. D == 1 is Bitcoin-style "difficulty 1".
#define B2B_DEFAULT_DIFF     1
#define B2B_HASH_BATCH       1500
#define B2B_GEN_CHECK_MASK   0xFF

// ---- shared job / result state --------------------------------------
struct B2BSharedJob {
    uint32_t gen;
    bool     active;
    uint8_t  sia_prevhash[32];
    uint8_t  work_root[32];
    uint8_t  ntime8[8];
    uint8_t  share_target[32];   // big-endian
    uint8_t  block_target[32];   // big-endian
    char     job_id[20];
    char     extranonce2_hex[17];
};

struct B2BResult {
    uint32_t gen;
    uint32_t count;        // nonces tried in this batch
    double   best_diff;    // best (lowest) hash seen this batch, as difficulty
    bool     have_share;
    bool     is_block;
    double   share_diff;
    uint8_t  nonce8[8];
    uint8_t  hash_be[32];
};

static std::mutex           s_mtx;
static B2BSharedJob         s_job = {};
static std::list<B2BResult> s_results;
static volatile uint32_t    s_cur_gen = 0;

struct B2BPending { unsigned long id; bool is_block; double diff; };
static std::list<B2BPending> s_pending;

// ---------------------------------------------------------------------
static void b2b_job_stop() {
    std::lock_guard<std::mutex> lk(s_mtx);
    s_job.active = false;
    s_job.gen++;
    s_cur_gen = s_job.gen;
    s_results.clear();
    s_pending.clear();
}

static void hex64(const uint8_t v[8], char out[17]) {
    static const char* d = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) { out[i*2] = d[v[i] >> 4]; out[i*2+1] = d[v[i] & 0xF]; }
    out[16] = 0;
}

// ---------------------------------------------------------------------
//  Hashing task
// ---------------------------------------------------------------------
void minerWorkerBlake2b(void* task_id) {
    const uint32_t id = (uint32_t)task_id;
    Serial.printf("[B2B] miner task %u started on core %d\n", id, xPortGetCoreID());

    B2BSharedJob local;
    uint32_t my_gen = 0xFFFFFFFF;
    uint64_t nonce_ctr = 0;
    uint8_t  nonce8[8], hash_be[32], best_hash[32];
    uint32_t wdt = 0;

    for (;;) {
        {
            std::lock_guard<std::mutex> lk(s_mtx);
            if (!s_job.active) local.gen = 0xFFFFFFFF;
            else               local = s_job;
        }

        if (local.gen == 0xFFFFFFFF) {
            vTaskDelay(20 / portTICK_PERIOD_MS);
            esp_task_wdt_reset();
            continue;
        }

        if (local.gen != my_gen) {
            my_gen = local.gen;
            // split the 64-bit nonce space across up to 4 tasks by the top 2 bits
            nonce_ctr = ((uint64_t)(id & 0x3)) << 62;
        }

        B2BResult res = {};
        res.gen = my_gen;
        memset(best_hash, 0xFF, 32);

        uint32_t n = 0;
        for (; n < B2B_HASH_BATCH; ++n) {
            for (int b = 0; b < 8; ++b) nonce8[b] = (uint8_t)(nonce_ctr >> (8 * b));
            nonce_ctr++;

            b2b_pow_hash_nonce(local.sia_prevhash, local.work_root, nonce8, local.ntime8, hash_be);

            if (memcmp(hash_be, best_hash, 32) < 0) memcpy(best_hash, hash_be, 32);

            if (b2b_hash_cmp_target(hash_be, local.share_target) <= 0) {
                res.have_share = true;
                res.is_block = (b2b_hash_cmp_target(hash_be, local.block_target) <= 0);
                res.share_diff = b2b_share_difficulty(hash_be);
                memcpy(res.nonce8, nonce8, 8);
                memcpy(res.hash_be, hash_be, 32);
                ++n;
                break;
            }

            if ((n & B2B_GEN_CHECK_MASK) == 0 && s_cur_gen != my_gen) break;
        }
        res.count = n;
        res.best_diff = b2b_share_difficulty(best_hash);

        {
            std::lock_guard<std::mutex> lk(s_mtx);
            if (s_results.size() < 24) s_results.push_back(res);
        }

        if (++wdt >= 8) { wdt = 0; esp_task_wdt_reset(); }
    }
}

// ---------------------------------------------------------------------
//  Stratum task
// ---------------------------------------------------------------------
static WiFiClient    s_client;
static IPAddress     s_serverIP(0, 0, 0, 0);
static b2b_subscribe s_sub;
static uint64_t      s_diff = B2B_DEFAULT_DIFF;
static uint64_t      s_extranonce2 = 1;
static unsigned long s_lastTX = 0;

static bool b2b_connect() {
    if (s_client.connected()) return true;
    Serial.println("[B2B] connecting to gateway...");
    if (s_serverIP == IPAddress(0, 0, 0, 0))
        WiFi.hostByName(Settings.PoolAddress.c_str(), s_serverIP);
    if (!s_client.connect(s_serverIP, Settings.PoolPort)) {
        Serial.printf("[B2B] connect to %s:%d failed\n",
                      Settings.PoolAddress.c_str(), Settings.PoolPort);
        WiFi.hostByName(Settings.PoolAddress.c_str(), s_serverIP);
        return false;
    }
    return true;
}

static void b2b_publish_job(const b2b_job& j) {
    uint8_t en12[12], en2[8];
    uint64_t e2 = s_extranonce2++;
    for (int i = 0; i < 8; ++i) en2[i] = (uint8_t)(e2 >> (8 * i));

    int e1n = (s_sub.extranonce1_len > 0 && s_sub.extranonce1_len <= 4) ? s_sub.extranonce1_len : 4;
    memset(en12, 0, sizeof(en12));
    memcpy(en12, s_sub.extranonce1, e1n);
    memcpy(en12 + 4, en2, 8);

    uint8_t root[32], starget[32], btarget[32];
    b2b_work_root(j.commitment, en12, root);
    b2b_share_target_from_diff(s_diff, starget);
    b2b_target_from_nbits(j.nbits, btarget);

    {
        std::lock_guard<std::mutex> lk(s_mtx);
        memcpy(s_job.sia_prevhash, j.sia_prevhash, 32);
        memcpy(s_job.work_root, root, 32);
        memcpy(s_job.ntime8, j.ntime8, 8);
        memcpy(s_job.share_target, starget, 32);
        memcpy(s_job.block_target, btarget, 32);
        memset(s_job.job_id, 0, sizeof(s_job.job_id));
        strncpy(s_job.job_id, j.job_id, sizeof(s_job.job_id) - 1);
        hex64(en2, s_job.extranonce2_hex);
        s_job.active = true;
        s_job.gen++;
        s_cur_gen = s_job.gen;
        s_results.clear();
    }
    templates++;
    Serial.printf("[B2B] job %s  diff=%lu  extranonce2=%s\n",
                  j.job_id, (unsigned long)s_diff, s_job.extranonce2_hex);
}

static void b2b_apply_difficulty() {
    std::lock_guard<std::mutex> lk(s_mtx);
    if (s_job.active) b2b_share_target_from_diff(s_diff, s_job.share_target);
}

static void b2b_drain_results() {
    std::list<B2BResult> local;
    {
        std::lock_guard<std::mutex> lk(s_mtx);
        local.swap(s_results);
    }
    for (B2BResult& r : local) {
        hashes += r.count;
        while (hashes >= 1000000) { hashes -= 1000000; Mhashes++; }

        if (r.best_diff > best_diff) best_diff = r.best_diff;

        if (!r.have_share || !s_client.connected()) continue;

        char worker[80], job_id[20], en2_hex[17];
        uint8_t ntime8[8];
        bool stale = false;
        {
            std::lock_guard<std::mutex> lk(s_mtx);
            if (r.gen != s_job.gen) {
                stale = true;
            } else {
                memcpy(job_id, s_job.job_id, sizeof(job_id));
                memcpy(en2_hex, s_job.extranonce2_hex, sizeof(en2_hex));
                memcpy(ntime8, s_job.ntime8, 8);
            }
        }
        if (stale) continue;
        strncpy(worker, Settings.BtcWallet, sizeof(worker) - 1);
        worker[sizeof(worker) - 1] = 0;

        unsigned long sid = 0;
        if (b2b_stratum_submit(s_client, worker, job_id, en2_hex, ntime8, r.nonce8, sid)) {
            s_lastTX = millis();
            s_pending.push_back({sid, r.is_block, r.share_diff});
            if (s_pending.size() > 16) s_pending.pop_front();
            Serial.print("[B2B] submitted share diff="); Serial.print(r.share_diff, 4);
            Serial.println(r.is_block ? " (BLOCK!)" : "");
        }
    }
}

static void b2b_handle_ack(unsigned long id, bool ok) {
    for (auto it = s_pending.begin(); it != s_pending.end(); ++it) {
        if (it->id != id) continue;
        if (ok) {
            if (it->diff > best_diff) best_diff = it->diff;
            shares++;
            if (it->is_block) { valids++; Serial.println("[B2B] *** BLOCK ACCEPTED ***"); }
        } else {
            Serial.printf("[B2B] share %lu rejected by gateway\n", id);
        }
        s_pending.erase(it);
        return;
    }
}

void runStratumWorkerBlake2b(void* name) {
    (void)name;
    Serial.printf("\n[B2B] stratum task started on core %d\n", xPortGetCoreID());
    blake2b_selftest_run();

    b2b_job    job;
    uint64_t   diff = 0;
    bool       subscribed = false;
    uint32_t   last_job_ms = millis();
    job.valid = false;

    for (;;) {
        if (WiFi.status() != WL_CONNECTED) {
            mMonitor.NerdStatus = NM_Connecting;
            b2b_job_stop();
            subscribed = false;
            WiFi.reconnect();
            vTaskDelay(5000 / portTICK_PERIOD_MS);
            continue;
        }

        if (!b2b_connect()) {
            b2b_job_stop();
            subscribed = false;
            vTaskDelay(((1 + rand() % 30) * 1000) / portTICK_PERIOD_MS);
            continue;
        }

        if (!subscribed) {
            if (!b2b_stratum_subscribe(s_client, s_sub)) {
                s_client.stop();
                vTaskDelay(2000 / portTICK_PERIOD_MS);
                continue;
            }
            b2b_stratum_authorize(s_client, Settings.BtcWallet, Settings.PoolPassword);
            // The gateway/pool sets the difficulty itself right after subscribe.
            // mining.suggest_difficulty is not universally supported (public-pool
            // forks reject it), so we don't send it.
            subscribed = true;
            s_lastTX = millis();
            last_job_ms = millis();
        }

        while (s_client.connected() && s_client.available()) {
            String line = s_client.readStringUntil('\n');
            unsigned long msg_id = 0;
            switch (b2b_stratum_parse(line, job, diff, msg_id)) {
                case B2B_STRATUM_NOTIFY:
                    b2b_publish_job(job);
                    mMonitor.NerdStatus = NM_hashing;
                    last_job_ms = millis();
                    s_lastTX = millis();
                    break;
                case B2B_STRATUM_SET_DIFFICULTY:
                    s_diff = diff ? diff : 1;
                    Serial.printf("[B2B] set_difficulty %lu\n", (unsigned long)s_diff);
                    b2b_apply_difficulty();
                    break;
                case B2B_STRATUM_RESULT_OK:    b2b_handle_ack(msg_id, true);  break;
                case B2B_STRATUM_RESULT_ERROR: b2b_handle_ack(msg_id, false); break;
                default: break;
            }
        }

        b2b_drain_results();

        // The pool pushes a fresh mining.notify every ~30-60s; prolonged silence
        // means the socket is dead. Reconnect rather than mine stale work.
        uint32_t now = millis();
        if (now < last_job_ms) last_job_ms = now;
        if (now > last_job_ms + 4 * 60 * 1000) {
            Serial.println("[B2B] no job for 4 min, reconnecting");
            s_client.stop();
            subscribed = false;
            b2b_job_stop();
            continue;
        }

        vTaskDelay(20 / portTICK_PERIOD_MS);
    }
}
