# BLAKE2b proof-of-work backend (`-D POW_BLAKE2B`)

> **What this is.** An optional mining backend for the *btc-blake2b* hard fork —
> Luke Dashjr's `pow_hf_blake2b` branch of Bitcoin Knots (BIP-110-inspired),
> activating at block **961640**. It is a **contentious hard fork**: a separate
> chain with a separate coin, not an upgrade to Bitcoin. SHA-256d miners cannot
> produce valid blocks on it and vice-versa. Enabling this backend does **not**
> let the device mine Bitcoin (BTC) — for BTC, build without `POW_BLAKE2B`.
>
> Sources this was reverse-engineered from (RC-stage software; the wire format
> may still change before/after launch):
> * Knots `luke-jr/bitcoin@pow_hf_blake2b` — `src/primitives/block.{h,cpp}`, `src/pow.cpp`
> * `innerhat-dev/datum_gateway@master` — `src/datum_pow.{c,h}`, `src/datum_stratum.c`
>
> A byte-for-byte Python mirror lives in [`tools/blake2b_pow_ref.py`](../tools/blake2b_pow_ref.py);
> it generates the self-test vectors in `src/blake2b/blake2b_vectors.h`.

## Topology

```
bitcoind (Bitcoin Knots 29.4.x, blake2b)  --RPC-->  datum_gateway (blake2b fork)
                                                          |  Stratum v1 (Sia-style)
                                                          |  default port 23334
                                                     NerdMiner (this firmware)
```

The NerdMiner connects to your **local datum_gateway**, not to bitcoind and not
to a remote pool. Point `PoolAddress`/`PoolPort` at the gateway's stratum
listener.

## What the miner actually hashes

Although a consensus block header is now 164 bytes ("header v2"), a Sia-style
Stratum miner only ever hashes an **80-byte work buffer** with a **single
BLAKE2b-256** (standard BLAKE2b, no key/salt/personalisation). Every SHA-256
tagged hash and all 164-byte assembly is done gateway-side and delivered
pre-computed in `mining.notify`.

### `mining.subscribe`

Response:
```
{"error":null,"id":<id>,"result":[[["mining.notify","<sid>1"],
  ["mining.set_difficulty","<sid>2"]],"<extranonce1>",8]}
```
* `extranonce1` — 8 hex chars = **4 bytes**
* `extranonce2_size` — **8 bytes** (the trailing `8`)

### `mining.set_difficulty`

```
{"id":null,"method":"mining.set_difficulty","params":[<integerD>]}
```
Integer `D`. Share target = `(2**224 - 1) >> floor(log2(D))`, compared as a
big-endian 256-bit number.

### `mining.notify` params (BLAKE2b job)

| # | field | meaning |
|---|-------|---------|
| 0 | `job_id` | 16 hex chars + 2 hex `cbselect` (`00`); echo the whole string in submit. `Q…`/`N…` prefixes = quick-diff / new-block variants |
| 1 | `prevhash` | **already `sia_prevhash`** — 32 bytes, use directly as `work[0..32]` |
| 2 | `coinb1` | 39 bytes: `00 00 00` \| `commitment(32)` \| `00 00 00 00`. **`commitment = coinb1[3..35]`** |
| 3 | `coinb2` | `""` (empty) |
| 4 | `merkle_branch` | `[]` (empty) |
| 5 | `version` | template version, hex (informational for the miner) |
| 6 | `nbits` | network target, compact hex — used to detect a real block solve |
| 7 | `ntime` | **8 bytes**: `time_offset(4 LE)` \| `curtime(4 LE)` — echo unchanged in submit |
| 8 | `clean_jobs` | bool |

### Building a share

```
extranonce12 = bytes(extranonce1_hex)        # 4 bytes
             + extranonce2                    # 8 bytes, miner's choice (counter)

work_root  = BLAKE2b256( 00 00 00 00 | commitment(32) | 00 00 00 00 | extranonce12(12) )   # 52-byte input

work[ 0..32] = prevhash            (from notify param 1)
work[32..40] = nonce8              (rolled freely: 2^64 space per extranonce2)
work[40..48] = ntime8             (notify param 7, unchanged)
work[48..80] = work_root

pow_hash   = BLAKE2b256(work)                 # 32 bytes, read big-endian
accept if  pow_hash <= share_target
block  if  pow_hash <= target_from_nbits(nbits)
```

Rolling only `nonce8` and keeping `ntime8` at the template value keeps the
reconstructed consensus `nTime` correct whether or not the template set the
time-offset flag (the node adds `time_offset` back to `curtime - time_offset`).

### `mining.submit` params

```
[ "<worker>", "<job_id>", "<extranonce2: 16 hex>", "<ntime8: 16 hex>", "<nonce8: 16 hex>" ]
```
No version-rolling field (we do not send `mining.configure`).

## Target / difficulty math

* `floorPoT(D)` = index of the highest set bit of `D` (`D.bit_length() - 1`).
* `share_target = (2**224 - 1) >> floorPoT(D)` — 4 zero bytes, then 28 `0xFF`,
  shifted right.
* `target_from_nbits` — standard Bitcoin compact encoding.
* Display "difficulty" here is an approximation: `2**224 / hashvalue`
  (monotone, and on the same scale the gateway's `D` uses).

## Performance

BLAKE2b has **no ESP32 hardware acceleration** (the SHA engine is unusable for
it). The hot loop is one 12-round BLAKE2b compression of a single 128-byte block
per nonce — pure software, 64-bit ARX on a 32-bit core. Expect a hashrate in the
same ballpark as (or below) the current software-SHA path, i.e. this stays an
educational / lottery miner. There is no midstate shortcut: the whole 80-byte
message is one block and finalisation depends on the length.

## Files

| file | purpose |
|------|---------|
| `src/blake2b/nerd_blake2b.{h,c}` | standard BLAKE2b (RFC 7693), no key |
| `src/blake2b/blake2b_pow.{h,cpp}` | work_root / work / pow_hash, target + difficulty math, plus SHA-256 audit helpers |
| `src/blake2b/blake2b_vectors.h` | generated self-test vectors |
| `src/blake2b/blake2b_selftest.{h,cpp}` | power-on known-answer tests |
| `src/blake2b/stratum_blake2b.{h,cpp}` | Sia-style Stratum v1 client |
| `src/blake2b/mining_blake2b.{h,cpp}` | stratum + worker tasks (replace the SHA path when `POW_BLAKE2B`) |
| `tools/blake2b_pow_ref.py` | Python reference / vector generator |

## On-screen / serial indication

To make it obvious the device is **not** mining BTC, `-D POW_BLAKE2B` swaps some
wording (`version.h` → `POW_ALGO_LABEL` = `"BLAKE2b"`, `VERSION_DISPLAY`):

* boot serial banner ("Mining the btc-blake2b hard fork (NOT Bitcoin/BTC)")
* TFT loading screen shows `V1.8.3 BLAKE2b`
* T-Display S3 mining screen: a small `BLAKE2b` badge top-left
  (`tDisplayDriver.cpp`, nudge the coords if it clashes with your art)
* SSD1306 OLED: header reads `NERDMINER BLAKE2b`, splash adds `BLAKE2b fork`
* headless (no-display / LED) builds: every serial stats line is prefixed `[BLAKE2b]`

The mining-screen **background bitmaps** (`src/media/images_*.h`, one set per
resolution) still carry the original Bitcoin art — replacing those is a separate
asset job and is not done here.

## Status / caveats

* Verified: BLAKE2b core and the full PoW construction against the Python mirror
  of the C++/C sources (run the self-test at boot — it logs to Serial).
* **Not** verified end-to-end against a live gateway. Do that once the chain is
  up: run `datum_gateway` locally and watch `[B2B]` logs for accepted shares.
* The fork's software is release-candidate; if the gateway changes the notify /
  submit shape, update `stratum_blake2b.cpp` and `tools/blake2b_pow_ref.py`
  together.
