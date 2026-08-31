/*
 * mining_blake2b - stratum + hashing tasks for the btc-blake2b hard fork.
 * Drop-in replacement for runStratumWorker / minerWorkerSw when POW_BLAKE2B
 * is defined.  See docs/BLAKE2B_MINING.md.
 */
#ifndef MINING_BLAKE2B_H_
#define MINING_BLAKE2B_H_

#ifdef __cplusplus
extern "C" {
#endif

/* FreeRTOS task entry points */
void runStratumWorkerBlake2b(void* name);
void minerWorkerBlake2b(void* task_id);

#ifdef __cplusplus
}
#endif

#endif /* MINING_BLAKE2B_H_ */
