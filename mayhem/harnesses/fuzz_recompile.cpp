// XenonRecomp CLI pipeline on a fuzzed executable image (XEX2 or big-endian ELF):
// mirrors XenonRecomp/main.cpp — Recompiler::LoadConfig(config.toml) -> Analyse() -> Recompile(header).
// LoadConfig reads the image named by the config's file_path and runs Image::ParseImage on it;
// Analyse walks .pdata and runs Function::Analyze on every bl target; Recompile emits C++ for each
// function into out_directory_path. The config is fixed; only the image is fuzzed.
#include "pch.h"
#include "recompiler.h"
#include "fuzz_common.h"

static const char kConfig[] =
    "[main]\n"
    "file_path = \"image.bin\"\n"
    "out_directory_path = \"out\"\n";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Image::ParseImage (XenonUtils/image.cpp) dispatches on a 4-byte magic (\x7fELF / XEX2) that it
    // reads without a size check, so every image it can load is at least 4 bytes; shorter inputs
    // are rejected here (the empty/short-file read in ParseImage is a known upstream bug, not a target).
    if (size < 4)
        return -1;
    const std::string& dir = FuzzScratchDir();
    static bool initialised = false;
    if (!initialised)
    {
        FuzzWriteFile(dir + "/config.toml", kConfig, sizeof(kConfig) - 1);
        FuzzWriteFile(dir + "/ppc_context.h", "// ppc_context\n", 15);
        initialised = true;
    }

    // Fresh output dir per input: SaveCurrentOutData skips rewriting identical files, so a
    // leftover file from an earlier input would otherwise change this input's behaviour.
    std::error_code ec;
    std::filesystem::remove_all(dir + "/out", ec);
    std::filesystem::create_directory(dir + "/out", ec);
    FuzzWriteFile(dir + "/image.bin", data, size);

    Recompiler recompiler;
    if (!recompiler.LoadConfig(dir + "/config.toml"))
        return 0;

    recompiler.Analyse();

    auto entry = recompiler.image.symbols.find(recompiler.image.entry_point);
    if (entry != recompiler.image.symbols.end())
        entry->name = "_xstart";

    recompiler.Recompile(std::filesystem::path(dir + "/ppc_context.h"));
    return 0;
}
