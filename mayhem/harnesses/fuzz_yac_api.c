/*
 * fuzz_yac_api — drives the PHP `Yac` class (yac.c + serializer + storage + LZ4) through the PHP
 * embed SAPI with an op stream decoded from the input: new Yac(prefix), set/add (scalar or array of
 * pairs), get (string or array), delete, has, flush, info, dump, and property __get/__set. Values are
 * built from the input: null, bool, int, double, short/long strings (long ones cross the LZ4
 * compress threshold), nested arrays and stdClass objects (serializer).
 *
 * yac is linked in statically and registered as an additional module at module startup, the way a
 * `--enable-yac` PHP build does. State: shared memory persists across inputs, so every input begins
 * with yac_fuzz_reset() (flush + allocator segments and stats back to their startup values, see
 * yac_fuzz_reset.h) and then Yac::flush(); objects and zvals built for an input are released before
 * it returns.
 */
#include <stdint.h>
#include <string.h>
#include <sapi/embed/php_embed.h>
#include <zend_exceptions.h>
#include <zend_interfaces.h>
#include "yac_fuzz_reset.h"

extern zend_module_entry yac_module_entry;

static int yac_embed_startup(sapi_module_struct *sm) {
	return php_module_startup(sm, &yac_module_entry);
}

typedef struct { const uint8_t *p; size_t n; } rd;
static uint8_t get8(rd *r) { if (!r->n) return 0; r->n--; return *r->p++; }
static uint32_t get32(rd *r) { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)get8(r) << (8 * i); return v; }
static zend_string *getstr(rd *r, unsigned lenmask) {
	unsigned l = get8(r) & lenmask;
	if (l > r->n) l = (unsigned)r->n;
	zend_string *s = zend_string_init((const char *)r->p, l, 0);
	r->p += l; r->n -= l;
	return s;
}

static void make_value(rd *r, zval *out, int depth) {
	uint8_t t = get8(r);
	switch (t % 10) {
	case 0: ZVAL_NULL(out); break;
	case 1: ZVAL_BOOL(out, t & 0x10); break;
	case 2: ZVAL_LONG(out, (zend_long)(((uint64_t)get32(r) << 32) | get32(r))); break;
	case 3: { uint64_t b = ((uint64_t)get32(r) << 32) | get32(r); double d; memcpy(&d, &b, sizeof d); ZVAL_DOUBLE(out, d); break; }
	case 4: case 5: ZVAL_STR(out, getstr(r, 0xff)); break;
	case 6: { /* long string: a short chunk repeated, up to ~64K (crosses compress_threshold) */
		zend_string *chunk = getstr(r, 0x1f);
		size_t want = (get32(r) % 65536);
		zend_string *s = zend_string_alloc(want, 0);
		for (size_t i = 0; i < want; i++) ZSTR_VAL(s)[i] = ZSTR_LEN(chunk) ? ZSTR_VAL(chunk)[i % ZSTR_LEN(chunk)] : (char)(i * 7);
		ZSTR_VAL(s)[want] = 0;
		zend_string_release(chunk);
		ZVAL_STR(out, s); break; }
	case 7: case 8: { /* array (nested) */
		array_init(out);
		unsigned n = depth < 4 ? get8(r) % 8 : 0;
		for (unsigned i = 0; i < n && r->n; i++) {
			zval v; make_value(r, &v, depth + 1);
			if (get8(r) & 1) { zend_string *k = getstr(r, 0x0f); zend_symtable_update(Z_ARRVAL_P(out), k, &v); zend_string_release(k); }
			else add_next_index_zval(out, &v);
		}
		break; }
	case 9: { /* stdClass with properties */
		object_init(out);
		unsigned n = depth < 4 ? get8(r) % 4 : 0;
		for (unsigned i = 0; i < n && r->n; i++) {
			zval v; make_value(r, &v, depth + 1);
			zend_string *k = getstr(r, 0x0f);
			if (ZSTR_LEN(k) && ZSTR_VAL(k)[0]) zend_std_write_property(Z_OBJ_P(out), k, &v, NULL);
			zend_string_release(k); zval_ptr_dtor(&v);
		}
		break; }
	}
}

static void call(zval *obj, const char *name, uint32_t argc, zval *argv) {
	zval ret; ZVAL_UNDEF(&ret);
	zend_function *fn = zend_hash_str_find_ptr(&Z_OBJCE_P(obj)->function_table, name, strlen(name));
	if (!fn) return;
	zend_call_known_instance_method(fn, Z_OBJ_P(obj), &ret, argc, argv);
	zval_ptr_dtor(&ret);
	if (EG(exception)) zend_clear_exception();
}

/* a key: a string, or (for the multi forms) an array of strings */
static void make_key(rd *r, zval *k) { ZVAL_STR(k, getstr(r, 0x3f)); }

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	php_embed_module.startup = yac_embed_startup;
	if (php_embed_init(0, NULL) != SUCCESS) abort();
	/* warnings would go to stdout on every call; keep them quiet (not input-controlled) */
	zend_string *de = zend_string_init("display_errors", 14, 1);
	zend_alter_ini_entry_chars(de, "0", 1, PHP_INI_SYSTEM, PHP_INI_STAGE_RUNTIME);
	zend_string_release(de);
	if (!zend_lookup_class(zend_string_init("Yac", 3, 1))) abort();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	rd r = { data, size };
	zend_class_entry *ce = zend_lookup_class(zend_string_init_interned("Yac", 3, 1));
	zval obj, arg[3];

	yac_fuzz_reset();
	{
		object_init_ex(&obj, ce);
		ZVAL_STR(&arg[0], getstr(&r, 0x3f)); /* prefix */
		call(&obj, "__construct", 1, arg);
		zval_ptr_dtor(&arg[0]);
		call(&obj, "flush", 0, NULL);

		while (r.n) {
			uint8_t op = get8(&r);
			switch (op % 12) {
			case 0: case 1: { /* set / add key, value, ttl */
				make_key(&r, &arg[0]); make_value(&r, &arg[1], 0); ZVAL_LONG(&arg[2], (op & 0x10) ? (get8(&r) % 4) : 0);
				call(&obj, (op % 12) ? "add" : "set", 3, arg);
				zval_ptr_dtor(&arg[0]); zval_ptr_dtor(&arg[1]); break; }
			case 2: { /* multi set / add: array of key => value */
				array_init(&arg[0]);
				unsigned n = get8(&r) % 6;
				for (unsigned i = 0; i < n && r.n; i++) {
					zend_string *k = getstr(&r, 0x3f); zval v; make_value(&r, &v, 1);
					zend_symtable_update(Z_ARRVAL(arg[0]), k, &v); zend_string_release(k);
				}
				call(&obj, (op & 0x10) ? "add" : "set", 1, arg);
				zval_ptr_dtor(&arg[0]); break; }
			case 3: case 4: { make_key(&r, &arg[0]); call(&obj, "get", 1, arg); zval_ptr_dtor(&arg[0]); break; }
			case 5: { /* multi get */
				array_init(&arg[0]);
				unsigned n = get8(&r) % 6;
				for (unsigned i = 0; i < n && r.n; i++) add_next_index_str(&arg[0], getstr(&r, 0x3f));
				call(&obj, "get", 1, arg); zval_ptr_dtor(&arg[0]); break; }
			case 6: { make_key(&r, &arg[0]); ZVAL_LONG(&arg[1], get8(&r) % 4); call(&obj, "delete", 2, arg); zval_ptr_dtor(&arg[0]); break; }
			case 7: { make_key(&r, &arg[0]); call(&obj, "has", 1, arg); zval_ptr_dtor(&arg[0]); break; }
			case 8: { ZVAL_LONG(&arg[0], get8(&r)); ZVAL_LONG(&arg[1], get8(&r) % 8); call(&obj, "dump", 2, arg); break; }
			case 9: call(&obj, "info", 0, NULL); break;
			case 10: { /* property write: $yac->key = value */
				zend_string *k = getstr(&r, 0x3f); zval v; make_value(&r, &v, 0);
				zend_update_property(ce, Z_OBJ(obj), ZSTR_VAL(k), ZSTR_LEN(k), &v);
				if (EG(exception)) zend_clear_exception();
				zend_string_release(k); zval_ptr_dtor(&v); break; }
			case 11: { /* property read: $yac->key */
				zend_string *k = getstr(&r, 0x3f); zval rv; ZVAL_UNDEF(&rv);
				zend_read_property(ce, Z_OBJ(obj), ZSTR_VAL(k), ZSTR_LEN(k), 1, &rv);
				zval_ptr_dtor(&rv);
				if (EG(exception)) zend_clear_exception();
				zend_string_release(k); break; }
			}
		}
		zval_ptr_dtor(&obj);
	}
	return 0;
}
