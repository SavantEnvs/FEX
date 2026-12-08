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

# FEX's own offline suites, built by build.sh in build-tests/ with normal flags (upstream's instcountci.yml
# configuration on an x86 host: vixl simulator + disassembler, assertions on). Each suite is checked
# against its own output, so a binary that is missing or does nothing (exit 0 without output) FAILS:
#   1) Catch2 suites: unittests/APITests, FEXCore/unittests/APITests and FEXCore/unittests/Emitter (every
#      Arm64 emitter encoding vs. vixl's disassembly). Each binary's summary is parsed: "All tests passed
#      (A assertions in N test cases)" or "test cases: N | P passed | F failed". No summary = 1 failure; a
#      passing run with only "failed as expected" [!shouldfail] cases counts all its cases as passed.
#   2) InstructionCountCI: CodeSizeValidation decodes each JSON suite's x86 code, runs the IR passes and
#      the Arm64 JIT, and fails (rc != 0) when the emitted code's instruction count differs from the
#      recorded one. A suite passes only with rc 0 AND a freshly written results JSON listing its
#      "Instructions".
#   3) ASM tests (unittests/ASM, unittests/32Bit_ASM): every .asm program runs on the JIT (three JIT
#      configs) under the vixl simulator through TestHarnessRunner, which checks the final registers and
#      memory against the expected values in the file. Run through ctest; counts come from ctest's JUnit
#      report (tests upstream disables are "skipped"; known failures must still fail).
passed=0; failed=0; skipped=0
B="$SRC/build-tests"

catch2() { # <binary>
  local bin="$1" out rc
  if [ ! -x "$bin" ]; then echo "MISSING test binary $bin (build.sh should have built it)"; failed=$((failed+1)); return; fi
  out=$(cd "$B" && "$bin" 2>&1); rc=$?
  echo "== ${bin#"$B"/} (rc=$rc)"; echo "$out" | tail -n 2
  if [[ "$out" =~ All\ tests\ passed\ \(([0-9]+)\ assertions?\ in\ ([0-9]+)\ test\ cases?\) ]] && [ "$rc" -eq 0 ]; then
    passed=$((passed + BASH_REMATCH[2]))
  elif [[ "$out" =~ test\ cases:\ +([0-9]+)\ \|\ +([0-9]+)\ passed\ \|\ +([0-9]+)\ failed\ as\ expected ]] && [ "$rc" -eq 0 ]; then
    passed=$((passed + BASH_REMATCH[1]))   # [!shouldfail] cases that failed as Catch2 expected
  elif [[ "$out" =~ test\ cases:\ +([0-9]+)\ \|\ +([0-9]+)\ passed\ \|\ +([0-9]+)\ failed ]]; then
    passed=$((passed + BASH_REMATCH[2])); failed=$((failed + BASH_REMATCH[3]))
  elif [[ "$out" =~ test\ cases:\ +([0-9]+)\ \|\ +([0-9]+)\ failed ]]; then
    failed=$((failed + BASH_REMATCH[2]))
  else
    failed=$((failed+1))
  fi
}
for t in Allocator ArgumentParser ExtendedVolatileMetadata fextl_function FileMappingBaseAddress Filesystem \
  InterruptableConditionVariable StringUtils WildcardMatcher; do catch2 "$B/Bin/$t"; done
for f in "$SRC"/FEXCore/unittests/APITests/*.cpp; do t=$(basename "$f" .cpp); catch2 "$B/FEXCore_Tests/FEXCore_Tests_$t"; done
for f in "$SRC"/FEXCore/unittests/Emitter/*.cpp; do t=$(basename "$f" .cpp); catch2 "$B/EmitterTests/Emitter_$t"; done

# 2) InstructionCountCI: one test per JSON suite.
icp=0; icf=0; res=$(mktemp -d)
while IFS= read -r src; do
  rel=${src#"$SRC"/}; in="$B/$rel.instcountci"; out="$res/$(echo "$rel" | tr / _)"
  if [ -x "$B/Bin/CodeSizeValidation" ] && [ -f "$in" ] && (cd "$B" && "$B/Bin/CodeSizeValidation" "$in" "$out" > "$out.log" 2>&1) \
     && grep -q '"Instructions"' "$out" 2>/dev/null; then
    icp=$((icp+1))
  else
    icf=$((icf+1)); echo "FAILED InstCountCI $rel"; tail -n 5 "$out.log" 2>/dev/null
  fi
done < <(find "$SRC/unittests/InstructionCountCI" -name '*.json' | sort)
rm -rf "$res"
echo "== InstructionCountCI: $icp passed, $icf failed"
passed=$((passed+icp)); failed=$((failed+icf))

# 3) ASM tests through ctest (JUnit report parsed; a missing report or zero tests = failure).
junit=$(mktemp)
(cd "$B" && ctest -j"$MAYHEM_JOBS" --timeout 302 -R '\.asm$' --output-junit "$junit" > "$junit.log" 2>&1)
grep -E "tests passed|tests failed out of" "$junit.log"
read -r ap af as < <(python3 -I - "$junit" <<'PY'
import sys, xml.etree.ElementTree as ET
try:
    cases = ET.parse(sys.argv[1]).getroot().iter("testcase")
except Exception:
    print(0, 1, 0); sys.exit()
p = f = s = 0
for c in cases:
    st = c.get("status", "")
    if st == "run" and c.find("failure") is None and c.find("error") is None: p += 1
    elif st in ("notrun", "disabled") or c.find("skipped") is not None: s += 1
    else: f += 1
print(p, f if p + f + s else 1, s)
PY
)
grep -A20 "The following tests FAILED" "$junit.log" | head -n 20
rm -f "$junit" "$junit.log"
echo "== ASM tests: ${ap:-0} passed, ${af:-1} failed, ${as:-0} skipped"
passed=$((passed + ${ap:-0})); failed=$((failed + ${af:-1})); skipped=$((skipped + ${as:-0}))

emit_ctrf "catch2+instcountci+ctest" "$passed" "$failed" "$skipped"
