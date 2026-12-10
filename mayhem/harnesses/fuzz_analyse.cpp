// XenonAnalyse CLI (`XenonAnalyse <image> <out.toml>`) on a fuzzed image: Image::ParseImage, then the
// SearchMask/ScanTable/ReadTable jump-table scan over every code section. The upstream main() is
// compiled into this TU renamed, and driven with the input written to a scratch file.
#include <string>
#define main xenon_analyse_main
#include "../../XenonAnalyse/main.cpp"
#undef main
#include "fuzz_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Image::ParseImage (XenonUtils/image.cpp) dispatches on a 4-byte magic (\x7fELF / XEX2) that it
    // reads without a size check, so every image it can load is at least 4 bytes; shorter inputs
    // are rejected here (the empty/short-file read in ParseImage is a known upstream bug, not a target).
    if (size < 4)
        return -1;
    const std::string& dir = FuzzScratchDir();
    std::string in = dir + "/image.bin";
    std::string outPath = dir + "/switches.toml";
    FuzzWriteFile(in, data, size);

    // main.cpp keeps its TOML text in a file-static string; reset it so each input starts clean.
    out.clear();

    char prog[] = "XenonAnalyse";
    char* argv[] = { prog, in.data(), outPath.data(), nullptr };
    xenon_analyse_main(3, argv);
    return 0;
}
