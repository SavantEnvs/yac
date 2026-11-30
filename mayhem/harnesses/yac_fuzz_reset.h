/*
 * yac_fuzz_reset() — put yac's shared storage back into its just-started state before each input.
 *
 * yac_storage_flush() clears only the key/meta/LRU tables; the value allocator's per-segment
 * bump pointer and epoch (storage/allocator/yac_allocator.c) and the shared hit/miss/kick/fail
 * stats survive it. Left alone, whether a set fits, recycles a segment or fails — and what info()
 * reports — would depend on earlier inputs. This restores exactly what yac_allocator_startup() and
 * yac_storage_startup() initialise (pos 0, epoch 1, gate/writers 0, zeroed stats), after the flush
 * has dropped every key that could still reference a segment. The fuzzers are single-threaded, so
 * no writer holds a segment across inputs.
 *
 * Kept on purpose: start_time (only feeds info()'s uptime) and the wall clock that TTL expiry
 * compares against (storage reads time(NULL) itself; inputs use TTLs of at most 15 s).
 */
#ifndef YAC_FUZZ_RESET_H
#define YAC_FUZZ_RESET_H
#include <string.h>
#include "storage/yac_storage.h"
#include "storage/yac_atomic.h"
#include "storage/allocator/yac_allocator.h"

static void yac_fuzz_reset(void) {
	unsigned int i;

	yac_storage_flush();
	for (i = 0; i < YAC_SG(segments_num); i++) {
		yac_segment_control *control = yac_allocator_segment_control(YAC_SG(segments)[i]);

		YAC_SEQ_STORE(&control->pos, 0);
		YAC_SEQ_STORE(&control->epoch, 1);
		YAC_SEQ_STORE(&control->gate, 0);
		YAC_SEQ_STORE(&control->writers, 0);
	}
	memset(&YAC_SG(stats), 0, sizeof(YAC_SG(stats)));
}
#endif
