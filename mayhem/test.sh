#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Runs, without compiling (mayhem/build.sh built both):
#  1) upstream's own suite, tests/*.phpt, through PHP's run-tests.php against the yac.so built with
#     normal flags (mayhem/build-test/modules/yac.so) — golden-output comparisons;
#  2) mayhem/build-test/yac_storage_selftest — known-answer checks of the storage layer.
TB="$SRC/mayhem/build-test"
PHP=/usr/bin/php8.4
for f in "$TB/modules/yac.so" "$TB/run-tests.php" "$TB/yac_storage_selftest" "$PHP"; do
  [ -e "$f" ] || { echo "test.sh: missing $f — run mayhem/build.sh first" >&2; emit_ctrf phpt+selftest 0 1 0; exit 1; }
done

passed=0 failed=0 skipped=0
log=$(mktemp)
( cd "$TB" && TEST_PHP_EXECUTABLE="$PHP" NO_INTERACTION=1 REPORT_EXIT_STATUS=1 \
    "$PHP" -n run-tests.php -n -p "$PHP" -d extension_dir="$TB/modules" -d extension=yac.so \
    -q --no-progress tests ) > "$log" 2>&1 || true
num() { grep -E "^$1" "$log" | head -1 | sed -E 's/^[^:]*:[[:space:]]*([0-9]+).*/\1/'; }
p=$(num 'Tests passed'); f=$(num 'Tests failed'); s=$(num 'Tests skipped')
if [ -z "$p" ]; then echo "test.sh: run-tests.php produced no summary:"; tail -40 "$log"; f=1; p=0; s=0; fi
grep -E '^FAIL' "$log" || true
passed=$((passed + p)); failed=$((failed + ${f:-0})); skipped=$((skipped + ${s:-0}))
echo "phpt: passed=$p failed=${f:-0} skipped=${s:-0}"

out=$("$TB/yac_storage_selftest" 2>&1); echo "$out"
sp=$(printf '%s\n' "$out" | grep -c '^ok ' || true)
sf=$(printf '%s\n' "$out" | grep -c '^not ok ' || true)
# the selftest declares 23 checks; a missing line is a failure
[ $((sp + sf)) -eq 23 ] || sf=$((23 - sp))
passed=$((passed + sp)); failed=$((failed + sf))
rm -f "$log"
emit_ctrf "php-run-tests+selftest" "$passed" "$failed" "$skipped"
