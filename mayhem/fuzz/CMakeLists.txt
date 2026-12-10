# Fuzz superproject: builds upstream's own CMake tree (the repo root) and adds the harnesses on top,
# without touching any upstream file. FUZZ_ENGINE / STANDALONE_OBJ come from mayhem/build.sh.
cmake_minimum_required(VERSION 3.20)
project(XenonRecompFuzz C CXX)

get_filename_component(XR_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
add_subdirectory("${XR_ROOT}" xenonrecomp)

set(H "${CMAKE_CURRENT_SOURCE_DIR}/../harnesses")
set(XR "${XR_ROOT}/XenonRecomp")

function(add_fuzzer name)
  cmake_parse_arguments(F "" "" "SOURCES;LIBS;DEFS;OPTS" ${ARGN})
  foreach(kind fuzz standalone)
    if(kind STREQUAL "fuzz")
      set(exe ${name})
      set(link ${FUZZ_ENGINE})
      set(extra "")
    else()
      set(exe ${name}-standalone)
      set(link "")
      set(extra ${STANDALONE_OBJ})
    endif()
    add_executable(${exe} ${F_SOURCES} "${LSAN_OFF}" ${extra})
    target_include_directories(${exe} PRIVATE "${H}")
    target_link_libraries(${exe} PRIVATE ${F_LIBS})
    target_compile_definitions(${exe} PRIVATE ${F_DEFS})
    target_compile_options(${exe} PRIVATE ${F_OPTS})
    separate_arguments(link_list UNIX_COMMAND "${link}")
    target_link_options(${exe} PRIVATE ${link_list})
    set_target_properties(${exe} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${FUZZ_OUT}")
  endforeach()
endfunction()

add_fuzzer(fuzz_recompile
  SOURCES "${H}/fuzz_recompile.cpp" "${XR}/recompiler.cpp" "${XR}/recompiler_config.cpp"
  LIBS LibXenonAnalyse XenonUtils fmt::fmt tomlplusplus::tomlplusplus xxHash::xxhash
  DEFS XENON_RECOMP_USE_ALIAS _CRT_SECURE_NO_WARNINGS
  OPTS -Wno-switch -Wno-unused-variable -Wno-null-arithmetic)
foreach(t fuzz_recompile fuzz_recompile-standalone)
  target_include_directories(${t} PRIVATE "${XR}")
  # Upstream's recompiler sources rely on the precompiled pch.h, as in XenonRecomp/CMakeLists.txt.
  target_precompile_headers(${t} PRIVATE "${XR}/pch.h")
endforeach()

add_fuzzer(fuzz_analyse
  SOURCES "${H}/fuzz_analyse.cpp" "${XR_ROOT}/XenonAnalyse/function.cpp"
  LIBS XenonUtils fmt::fmt)
target_include_directories(fuzz_analyse PRIVATE "${XR_ROOT}/XenonAnalyse")
target_include_directories(fuzz_analyse-standalone PRIVATE "${XR_ROOT}/XenonAnalyse")

add_fuzzer(fuzz_xex_patcher SOURCES "${H}/fuzz_xex_patcher.cpp" LIBS XenonUtils)
add_fuzzer(fuzz_xdbf SOURCES "${H}/fuzz_xdbf.cpp" LIBS XenonUtils)

# XDBFEntry is #pragma pack(1), so its be<uint64_t> ResourceID sits at entry+2: GetResource's
# `entry.ResourceID == id` is a UBSan misaligned member call on every real XDBF file (benign on
# x86-64/arm64 loads), and the halting check stopped fuzz_xdbf at the first resource lookup. Relax
# only -fsanitize=alignment, only on this one upstream file; ASan and the rest of UBSan stay halting.
set_source_files_properties("${XR_ROOT}/XenonUtils/xdbf_wrapper.cpp"
  DIRECTORY "${XR_ROOT}/XenonUtils"
  PROPERTIES COMPILE_OPTIONS "-fno-sanitize=alignment")
