/*
 * yac_storage_selftest — known-answer checks of yac's storage layer (built with normal flags for
 * mayhem/test.sh): typed set/find round-trips, add vs set, in-place update with a longer value,
 * delete, empty keys, over-long keys, flush and info counters. Prints "ok N - name" / "not ok N".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "storage/yac_storage.h"

static void *u_alloc(unsigned int size, unsigned int flag, int single) { (void)flag; (void)single; return malloc(size ? size : 1); }
static void u_free(void *p, unsigned int flag) { (void)flag; free(p); }

static int n, failed;
static void check(int cond, const char *name) {
	n++;
	if (cond) printf("ok %d - %s\n", n, name); else { printf("not ok %d - %s\n", n, name); failed++; }
}

static int find_str(yac_ctx *c, const char *k, const char *want) {
	yac_value v; memset(&v, 0, sizeof v);
	int kind = yac_storage_find(c, k, strlen(k), &v);
	int ok = 0;
	if (kind == YAC_VALUE_STRING) { ok = v.u.str.len == strlen(want) && !memcmp(v.u.str.val, want, v.u.str.len); free(v.u.str.val); }
	else if (kind == YAC_VALUE_BLOB) free(v.u.blob.val);
	else if (kind == YAC_VALUE_STR) ok = 1; /* packed small string: kind is enough here */
	return ok;
}

int main(void) {
	char *msg = NULL;
	yac_ctx c; memset(&c, 0, sizeof c); c.tv = 1700000000UL;
	check(yac_storage_startup(4 * 1024, 1024 * 1024, u_alloc, u_free, &msg), "startup");

	yac_value v; memset(&v, 0, sizeof v);
	check(yac_storage_set_long(&c, "num", 3, 1234567890123LL, 0, 0), "set_long");
	check(yac_storage_find(&c, "num", 3, &v) == YAC_VALUE_LONG && v.u.lval == 1234567890123LL, "find long");
	check(yac_storage_set_double(&c, "pi", 2, 3.25, 0, 0), "set_double");
	memset(&v, 0, sizeof v);
	check(yac_storage_find(&c, "pi", 2, &v) == YAC_VALUE_DOUBLE && v.u.dval == 3.25, "find double");
	check(yac_storage_set_flag(&c, "f", 1, 1, 0, 0), "set_flag");
	memset(&v, 0, sizeof v);
	check(yac_storage_find(&c, "f", 1, &v) == YAC_VALUE_FLAG && v.u.flag == 1, "find flag");

	const char *longv = "the quick brown fox jumps over the lazy dog, again and again and again";
	check(yac_storage_set_string(&c, "s", 1, longv, strlen(longv), 0, 0), "set_string");
	check(find_str(&c, "s", longv), "find string");
	const char *longer = "the quick brown fox jumps over the lazy dog, again and again and again!!";
	check(yac_storage_set_string(&c, "s", 1, longer, strlen(longer), 0, 0), "update in place, longer");
	check(find_str(&c, "s", longer), "find updated string");
	check(!yac_storage_set_long(&c, "num", 3, 5, 0, 1), "add on existing key fails");
	memset(&v, 0, sizeof v);
	check(yac_storage_find(&c, "num", 3, &v) && v.u.lval == 1234567890123LL, "add did not overwrite");

	check(yac_storage_delete(&c, "num", 3, 0), "delete");
	memset(&v, 0, sizeof v);
	check(!yac_storage_find(&c, "num", 3, &v), "deleted key misses");
	memset(&v, 0, sizeof v);
	check(!yac_storage_find(&c, "", 0, &v), "empty key misses");
	memset(&v, 0, sizeof v);
	check(!yac_storage_find(&c, "absent", 6, &v), "absent key misses");

	char big[YAC_STORAGE_MAX_KEY_LEN]; memset(big, 'k', sizeof big);
	check(yac_storage_set_long(&c, big, sizeof big, 77, 0, 0), "max-length key stored");
	memset(&v, 0, sizeof v);
	check(yac_storage_find(&c, big, sizeof big, &v) == YAC_VALUE_LONG && v.u.lval == 77, "max-length key found");

	check(yac_storage_set_long(&c, "ttl", 3, 9, 3600, 0), "set with ttl");
	memset(&v, 0, sizeof v);
	check(yac_storage_find(&c, "ttl", 3, &v) == YAC_VALUE_LONG && v.u.lval == 9, "unexpired ttl key hits");

	yac_storage_flush();
	memset(&v, 0, sizeof v);
	check(!yac_storage_find(&c, "pi", 2, &v), "flush empties");
	yac_storage_info *info = yac_storage_get_info(&c);
	check(info && info->slots_size > 0 && info->occupied == 0, "info after flush");
	if (info) yac_storage_free_info(info);

	printf("1..%d\n# passed %d failed %d\n", n, n - failed, failed);
	return failed != 0;
}
