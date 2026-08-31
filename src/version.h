#ifndef VERSION_H
#define VERSION_H

#define CURRENT_VERSION "V1.8.3"

/*
 * Proof-of-work backend labels. The default SHA-256d build is unchanged; the
 * BLAKE2b hard-fork build (-D POW_BLAKE2B, see docs/BLAKE2B_MINING.md) swaps
 * the on-screen / serial wording so it's obvious the device is NOT mining BTC.
 */
#ifdef POW_BLAKE2B
  #define POW_ALGO_LABEL   "BLAKE2b"
  #define POW_COIN_LABEL   "BTC-BLAKE2b"
  #define VERSION_DISPLAY  CURRENT_VERSION " " POW_ALGO_LABEL
#else
  #define POW_ALGO_LABEL   "SHA-256"
  #define POW_COIN_LABEL   "BTC"
  #define VERSION_DISPLAY  CURRENT_VERSION
#endif

#endif // VERSION_H
