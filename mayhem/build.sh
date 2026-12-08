#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# FEX needs its git submodules. CI may check them out (actions/checkout submodules: recursive); when
# a submodule dir is empty (plain clone, or the PATCH-tier tree), point it at the pinned copy the
# Dockerfile fetched into /opt/toolchains/deps/<name>-<sha>/src (same commit upstream's tree pins).
link_dep() { # <tree path> <deps name>
  local path="$1" dep
  dep=$(ls -d /opt/toolchains/deps/"$2"-*/src 2>/dev/null | head -n1)
  if [ -L "$path" ] || [ -n "$(ls -A "$path" 2>/dev/null)" ]; then return 0; fi
  [ -n "$dep" ] || { echo "missing submodule $path and no /opt/toolchains/deps/$2-*" >&2; exit 1; }
  rmdir "$path" 2>/dev/null || true
  ln -s "$dep" "$path"
}
link_dep External/vixl vixl
link_dep External/fmt fmt
link_dep External/xxhash xxhash
link_dep External/jemalloc_glibc jemalloc_glibc
link_dep External/rpmalloc rpmalloc
link_dep External/range-v3 range-v3
link_dep External/unordered_dense unordered_dense
link_dep External/Catch2 Catch2
link_dep External/drm-headers drm-headers
link_dep Source/Common/cpp-optparse cpp-optparse

# FEX only builds on an x86-64 host in its debug configuration, and its ARM64 JIT output only runs
# under the vixl simulator (upstream's own CI configuration). FEX's allocator hooks (jemalloc/rpmalloc)
# are turned off so ASan owns malloc. Build dirs match upstream's `[Bb]uild*` .gitignore entry.
# TUNE_ARCH=x86-64-v3 TUNE_CPU=none: upstream's default (TUNE_CPU=native) adds -march=native, which bakes
# the BUILD host's ISA (e.g. AVX-512 on some CI runners) into every binary; a Mayhem worker without it
# then dies with SIGILL (exit -4) as soon as FEX's Context code runs. These are upstream's own knobs for a
# fixed ISA; x86-64-v3 (AVX2, no AVX-512) because the x86-host build needs AVX (VectorRegType.h).
FEX_CMAKE_OPTS=(-G Ninja -DCMAKE_BUILD_TYPE=Release -DENABLE_X86_HOST_DEBUG=True -DENABLE_VIXL_SIMULATOR=True
  -DENABLE_LTO=False -DBUILD_FEXCONFIG=False -DENABLE_CCACHE=False
  -DENABLE_FEX_ALLOCATOR=False -DENABLE_JEMALLOC_GLIBC_ALLOC=False -DENABLE_OFFLINE_TELEMETRY=False
  -DENABLE_GDB_SYMBOLS=False -DCMAKE_CXX_SCAN_FOR_MODULES=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
  -DTUNE_ARCH=x86-64-v3 -DTUNE_CPU=none)

# 1) Sanitized + coverage-instrumented FEX (FEXCore, Common, CommonTools) for the harnesses, in two
#    trees. With ENABLE_FEX_ALLOCATOR off, upstream's JemallocLibs target misses FEXCore/include on its
#    include path (only the rpmalloc branch adds it), so it is passed explicitly to every tree.
#    - build-fuzz: ENABLE_ASSERTIONS=True, as upstream's own x86-host + simulator CI builds it
#      (vixl_simulator.yml, instcountci.yml). That turns on the IRValidation pass and every
#      LOGMAN_THROW_A* assert in the decoder, IR and JIT, so the compile, code-cache, code-map and
#      config targets stop where an invariant is first violated.
#    - build-fuzz-noassert: ENABLE_ASSERTIONS=False (upstream's release default), only for the ELF and
#      volatile-metadata parsers. There, LOGMAN_THROW_A input checks (ELFParser.h:412,
#      VolatileMetadata.cpp:72) stop every malformed input before the code that misuses the bad data,
#      code that release FEX (what users run) does reach.
FEX_INC="-I$SRC/FEXCore/include"
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS $FEX_INC"
build_tree() { # <dir> <ENABLE_ASSERTIONS>
  cmake -S . -B "$1" "${FEX_CMAKE_OPTS[@]}" -DBUILD_TESTING=False -DENABLE_ASSERTIONS="$2" \
    -DCMAKE_PROJECT_FEX_INCLUDE="$SRC/mayhem/fex_fuzz_overrides.cmake" \
    -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
    -DCMAKE_C_FLAGS_RELEASE="-O1" -DCMAKE_CXX_FLAGS_RELEASE="-O1"
  # CodeSizeValidation is upstream's compile-only tool; the harnesses reuse its compile/link lines.
  cmake --build "$1" -j"$MAYHEM_JOBS" --target CodeSizeValidation
}
build_tree build-fuzz True
build_tree build-fuzz-noassert False

# 2) Harnesses: compile each with the exact flags/includes of CodeSizeValidation's Main.cpp in its tree
#    and link it with that tool's link line (Main.cpp.o swapped for the harness), once with libFuzzer
#    and once with the standalone run-once driver.
mkdir -p build-fuzz/mayhem
read_cmd() { # <tree> <src> <obj>: prints the compile command for Main.cpp with the source/object replaced
  python3 -I - "$2" "$3" "$SRC/$1/compile_commands.json" <<'PY'
import json, sys, shlex
src, obj = sys.argv[1], sys.argv[2]
for e in json.load(open(sys.argv[3])):
    if e["file"].endswith("Source/Tools/CodeSizeValidation/Main.cpp"):
        args = e.get("arguments") or shlex.split(e["command"])
        out, skip = [], False
        for a in args:
            if skip: skip = False; continue
            if a in ("-o", "-c"): skip = (a == "-o"); continue
            if a.endswith("CodeSizeValidation/Main.cpp"): continue
            out.append(a)
        print(shlex.join(out + ["-c", src, "-o", obj]))
        break
PY
}
link_cmd() { # <tree>: CodeSizeValidation's link line, without ninja's ": && " / " && :" wrapper
  local l; l=$(cd "$1" && ninja -t commands Bin/CodeSizeValidation | tail -n1)
  l=${l#": && "}; printf '%s' "${l%" && :"}"
}
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build-fuzz/mayhem/standalone_main.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build-fuzz/mayhem/lsan_off.o
build_harness() { # <tree> <name> <source> [extra compile flags]
  local tree="$1" name="$2" src="$3" extra="${4:-}" obj="$SRC/build-fuzz/mayhem/$2.o" link cc
  cc=$(read_cmd "$tree" "$SRC/$src" "$obj"); [ -n "$cc" ] || { echo "no compile command for CodeSizeValidation" >&2; exit 1; }
  (cd "$tree" && eval "$cc $extra")
  link=$(link_cmd "$tree")
  link=${link//Source\/Tools\/CodeSizeValidation\/CMakeFiles\/CodeSizeValidation.dir\/Main.cpp.o/$obj $SRC/build-fuzz/mayhem/lsan_off.o}
  (cd "$tree" && eval "${link/-o Bin\/CodeSizeValidation/-o $SRC/$name} $LIB_FUZZING_ENGINE")
  (cd "$tree" && eval "${link/-o Bin\/CodeSizeValidation/-o $SRC/$name-standalone} $SRC/build-fuzz/mayhem/standalone_main.o")
}
build_harness build-fuzz fex_x86_compile64 mayhem/harnesses/fex_x86_compile.cpp -DFUZZ_GUEST_BITNESS=64
build_harness build-fuzz fex_x86_compile32 mayhem/harnesses/fex_x86_compile.cpp -DFUZZ_GUEST_BITNESS=32
build_harness build-fuzz fex_config_json mayhem/harnesses/fex_config_json.cpp
build_harness build-fuzz fex_code_cache mayhem/harnesses/fex_code_cache.cpp
build_harness build-fuzz fex_code_map mayhem/harnesses/fex_code_map.cpp
build_harness build-fuzz-noassert fex_elf_parser mayhem/harnesses/fex_elf_parser.cpp
build_harness build-fuzz-noassert fex_volatile_metadata mayhem/harnesses/fex_volatile_metadata.cpp

# 3) FEX's own offline test suites, built with the project's NORMAL flags in a separate tree that is
#    configured the way upstream's instcountci.yml configures an x86 host (vixl simulator + disassembler,
#    assertions on): the APITests (unittests/APITests), FEXCore's API and Arm64 emitter tests
#    (FEXCore/unittests), and InstructionCountCI (unittests/InstructionCountCI: CodeSizeValidation
#    decodes each JSON suite's x86 code, runs it through the IR passes and the Arm64 JIT, and the
#    emitted code must match the recorded instruction counts), and the ASM tests (unittests/ASM,
#    unittests/32Bit_ASM: nasm-assembled programs that TestHarnessRunner runs on the JIT under the
#    simulator, checking registers/memory against each file's expected values).
cmake -S . -B build-tests "${FEX_CMAKE_OPTS[@]}" -DBUILD_TESTING=True \
  -DENABLE_VIXL_DISASSEMBLER=True -DENABLE_ASSERTIONS=True \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS $FEX_INC" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS $FEX_INC"
FEXCORE_TESTS=$(cd FEXCore/unittests/APITests && ls -- *.cpp | sed 's/^/FEXCore_Tests_/; s/\.cpp$//')
EMITTER_TESTS=$(cd FEXCore/unittests/Emitter && ls -- *.cpp | sed 's/^/Emitter_/; s/\.cpp$//')
# shellcheck disable=SC2086 # one target per word
cmake --build build-tests -j"$MAYHEM_JOBS" --target \
  Allocator ArgumentParser ExtendedVolatileMetadata fextl_function FileMappingBaseAddress Filesystem \
  InterruptableConditionVariable StringUtils WildcardMatcher $FEXCORE_TESTS $EMITTER_TESTS \
  CodeSizeValidation instcountci_test_files TestHarnessRunner asm_files 32bit_asm_files
