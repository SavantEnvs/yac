#!/usr/bin/env bash
# mayhem/build.sh — build yac's fuzz targets, the standalone reproducers and the test suite.
#   fuzz_yac_api      PHP embed SAPI + yac (statically registered) — the Yac class API
#   fuzz_yac_storage  yac's storage layer (shm hash table, allocator, crc32), no PHP
# Test suite: the extension built with phpize + normal flags (tests/*.phpt via run-tests.php) and a
# known-answer storage selftest. Build dirs live under mayhem/build-*/ (gitignored, recreated here).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
PHPCFG=php-config8.4
PHP_INC=$($PHPCFG --includes)
PHP_LIBS="-lphp8.4 -lm"   # libphp8.4.so carries its own dependencies
YAC_SRCS="yac.c storage/yac_storage.c storage/crc/yac_crc32.c storage/allocator/yac_allocator.c
          storage/allocator/allocators/shm.c storage/allocator/allocators/mmap.c
          serializer/yac_serializer.c compressor/lz4/lz4.c"
STORAGE_SRCS="storage/yac_storage.c storage/crc/yac_crc32.c storage/allocator/yac_allocator.c
              storage/allocator/allocators/shm.c storage/allocator/allocators/mmap.c"
# what config.m4 detects on x86-64 linux (no config.h is generated for the direct build)
YAC_DEFS="-D_GNU_SOURCE -DHAVE_SHM_MMAP_ANON=1 -DHAVE_SHM_IPC=1 -DHAVE_SSE_CRC32=1 -msse4.2 -I$SRC"

FB=mayhem/build-fuzz
rm -rf "$FB"; mkdir -p "$FB"

# 1) yac itself, instrumented (ASan+UBSan+SanCov), as objects linked into the harnesses
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$FB/lsan_off.o"
objs=()
for s in $YAC_SRCS; do
  o="$FB/$(echo "$s" | tr / _).o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 $YAC_DEFS $PHP_INC -c "$s" -o "$o"
  objs+=("$o")
done
sobjs=()
for s in $STORAGE_SRCS; do sobjs+=("$FB/$(echo "$s" | tr / _).o"); done

# 2) harnesses: libFuzzer binary + standalone reproducer each
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $YAC_DEFS $PHP_INC -c mayhem/harnesses/fuzz_yac_api.c -o "$FB/fuzz_yac_api.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $YAC_DEFS -c mayhem/harnesses/fuzz_yac_storage.c -o "$FB/fuzz_yac_storage.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FB/standalone_main.o"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FB/fuzz_yac_api.o" "${objs[@]}" "$FB/lsan_off.o" $PHP_LIBS -o /mayhem/fuzz_yac_api
$CC $SANITIZER_FLAGS $DEBUG_FLAGS "$FB/standalone_main.o" "$FB/fuzz_yac_api.o" "${objs[@]}" "$FB/lsan_off.o" $PHP_LIBS -o /mayhem/fuzz_yac_api-standalone
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FB/fuzz_yac_storage.o" "${sobjs[@]}" "$FB/lsan_off.o" -lm -o /mayhem/fuzz_yac_storage
$CC $SANITIZER_FLAGS $DEBUG_FLAGS "$FB/standalone_main.o" "$FB/fuzz_yac_storage.o" "${sobjs[@]}" "$FB/lsan_off.o" -lm -o /mayhem/fuzz_yac_storage-standalone

# 3) test suite, NORMAL flags: the extension the way upstream builds it (phpize, out of the
#    source tree so nothing lands in tracked dirs) + the storage known-answer selftest
TB=mayhem/build-test
rm -rf "$TB"; mkdir -p "$TB"
cp -r yac.c php_yac.h yac_arginfo.h yac_legacy_arginfo.h config.m4 config.w32 storage serializer compressor tests "$TB/"
( cd "$TB" && env -u CFLAGS -u LDFLAGS phpize8.4 >/dev/null \
  && env -u CFLAGS -u LDFLAGS ./configure --with-php-config=$PHPCFG CC="$CC" CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" >/dev/null \
  && make -j"$MAYHEM_JOBS" >/dev/null )
test -f "$TB/modules/yac.so"
$CC -O2 $COVERAGE_FLAGS $YAC_DEFS mayhem/harnesses/yac_storage_selftest.c $STORAGE_SRCS -lm -o "$TB/yac_storage_selftest"
echo "build.sh: done"
