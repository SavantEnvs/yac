/*
 * fuzz_yac_storage — drives yac's shared-memory storage layer (storage/yac_storage.c, the segment
 * allocator and crc32) through its public C API with an op stream decoded from the input:
 * set_{flag,long,double,string,blob} (set or add), find, peek, delete, dump, get_info, flush.
 * The key table is tiny so probing chains, collisions, eviction and in-place updates are reached.
 *
 * State: the storage is started once (shared mmap); every input starts with yac_fuzz_reset()
 * (yac_storage_flush() plus every allocator segment's pos/epoch and the shared stats back to their
 * startup values, see yac_fuzz_reset.h), so each input's result depends only on that input. The one
 * exception kept on purpose: TTL expiry compares against time(NULL), which storage reads itself;
 * inputs only use TTLs of 0..15 s.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "storage/yac_storage.h"
#include "yac_fuzz_reset.h"

static void *u_alloc(unsigned int size, unsigned int flag, int single) {
	(void)flag; (void)single;
	return malloc(size ? size : 1);
}
static void u_free(void *p, unsigned int flag) { (void)flag; free(p); }

typedef struct { const uint8_t *p; size_t n; } rd;
static int get8(rd *r, uint8_t *o) { if (!r->n) return 0; *o = *r->p++; r->n--; return 1; }
static uint32_t get32(rd *r) { uint32_t v = 0; uint8_t b; for (int i = 0; i < 4 && get8(r, &b); i++) v |= (uint32_t)b << (8 * i); return v; }
static uint64_t get64(rd *r) { return (uint64_t)get32(r) | ((uint64_t)get32(r) << 32); }
/* a length-prefixed byte string straight out of the input */
static const char *getstr(rd *r, unsigned *len, unsigned lenmod) {
	uint8_t b = 0; get8(r, &b);
	unsigned l = b % lenmod;
	if (l > r->n) l = (unsigned)r->n;
	const char *s = (const char *)r->p; r->p += l; r->n -= l;
	*len = l; return s;
}

static void free_value(int kind, yac_value *v) {
	if (kind == YAC_VALUE_STRING && v->u.str.val) free(v->u.str.val);
	else if (kind == YAC_VALUE_BLOB && v->u.blob.val) free(v->u.blob.val);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	char *msg = NULL;
	/* the smallest sizes the allocator accepts: few slots, few segments */
	if (!yac_storage_startup(4 * 1024, 1024 * 1024, u_alloc, u_free, &msg)) abort();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	rd r = { data, size };
	yac_ctx ctx; memset(&ctx, 0, sizeof(ctx));
	yac_fuzz_reset();

	static char big[YAC_STORAGE_MAX_ENTRY_LEN + 64];
	uint8_t op;
	while (get8(&r, &op)) {
		unsigned klen, vlen;
		const char *key = getstr(&r, &klen, YAC_STORAGE_MAX_KEY_LEN + 1);
		/* 0..48: the storage API requires len <= YAC_STORAGE_MAX_KEY_LEN; its caller enforces it
		 * (yac.c checks prefix_len + key len > YAC_STORAGE_MAX_KEY_LEN before every call) */
		uint8_t flags = 0; get8(&r, &flags);
		int ttl = (flags & 0x08) ? (int)(flags >> 4) : 0;
		int add = flags & 1;
		switch (op % 13) {
		case 0: yac_storage_set_flag(&ctx, key, klen, flags >> 1, ttl, add); break;
		case 1: yac_storage_set_long(&ctx, key, klen, (int64_t)get64(&r), ttl, add); break;
		case 2: { uint64_t b = get64(&r); double d; memcpy(&d, &b, sizeof d);
			yac_storage_set_double(&ctx, key, klen, d, ttl, add); break; }
		case 3: { const char *v = getstr(&r, &vlen, 256);
			yac_storage_set_string(&ctx, key, klen, v, vlen, ttl, add); break; }
		case 4: { const char *v = getstr(&r, &vlen, 256); unsigned meta = get32(&r);
			yac_storage_set_blob(&ctx, key, klen, v, vlen, meta, ttl, add); break; }
		case 5: { /* large value: input bytes repeated, size from input (segment-limit edge) */
			unsigned want = get32(&r) % sizeof(big);
			const char *v = getstr(&r, &vlen, 256);
			for (unsigned i = 0; i < want; i++) big[i] = vlen ? v[i % vlen] : (char)i;
			yac_storage_set_string(&ctx, key, klen, big, want, ttl, add); break; }
		case 6: case 7: { yac_value v; memset(&v, 0, sizeof v);
			free_value(yac_storage_find(&ctx, key, klen, &v), &v); break; }
		case 8: { yac_item it; yac_storage_peek(&ctx, key, klen, &it); break; }
		case 9: yac_storage_delete(&ctx, key, klen, ttl); break;
		case 10: { unsigned num = 0;
			yac_item_list *l = yac_storage_dump(flags, 0, &num, NULL, NULL);
			if (l) yac_storage_free_list(l); break; }
		case 11: { yac_storage_info *info = yac_storage_get_info(&ctx);
			if (info) yac_storage_free_info(info); break; }
		case 12: yac_storage_flush(); break;
		}
	}
	yac_storage_commit_stats(&ctx);
	return 0;
}
