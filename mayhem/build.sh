#!/usr/bin/env bash
# mayhem/build.sh — builds the XenonRecomp fuzz harnesses (sanitized, libFuzzer + standalone) and the
# upstream XenonRecomp / XenonAnalyse CLIs with normal flags for mayhem/test.sh. Idempotent, offline:
# every dependency is a git submodule under thirdparty/ (checked out by CI before the image build).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX
cd "${SRC:-/mayhem}"
SRC="$PWD"

if [ ! -f thirdparty/fmt/CMakeLists.txt ]; then
  echo "thirdparty submodules are missing: check out with --recursive" >&2
  exit 1
fi

B="$SRC/mayhem/build-fuzz"
mkdir -p "$B"
# Run-once driver as a C object (clang++ would mangle its LLVMFuzzerTestOneInput reference).
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

# LeakSanitizer is off in every fuzz and standalone binary: mayhem/lsan_off.cc is linked into each.
# 1) Sanitized + coverage-instrumented build of the whole project (XenonUtils, LibXenonAnalyse,
#    disasm, lzxd, tiny-AES, recompiler) plus the harnesses. C++20: the headers use <span>.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S mayhem/fuzz -B "$B" -G Ninja \
  -DCMAKE_BUILD_TYPE= \
  -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" \
  -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS -std=c++20" \
  -DFUZZ_ENGINE="$SANITIZER_FLAGS $LIB_FUZZING_ENGINE" \
  -DSTANDALONE_OBJ="$B/standalone_main.o" \
  -DLSAN_OFF="$SRC/mayhem/lsan_off.cc" \
  -DCMAKE_EXE_LINKER_FLAGS="$SANITIZER_FLAGS" \
  -DFUZZ_OUT="$SRC"
cmake --build "$B" -j"$MAYHEM_JOBS" --target \
  fuzz_recompile fuzz_recompile-standalone fuzz_analyse fuzz_analyse-standalone \
  fuzz_xex_patcher fuzz_xex_patcher-standalone fuzz_xdbf fuzz_xdbf-standalone

# 2) Upstream's own CLIs with normal flags: the functional oracle for test.sh.
T="$SRC/mayhem/build-test"
cmake -S . -B "$T" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="-std=c++20 $COVERAGE_FLAGS"
cmake --build "$T" -j"$MAYHEM_JOBS" --target XenonRecomp XenonAnalyse
