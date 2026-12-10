// XexPatcher::apply (XenonUtils/xex_patcher.cpp): applies an XEX delta patch to a base XEX in memory,
// the path XenonRecomp takes for a config's patch_file_path. Input layout: a big-endian u32 length N,
// then N bytes of base XEX, then the patch XEX (the rest).
#include <cstdint>
#include <cstring>
#include <vector>
#include "xex_patcher.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4)
        return -1;
    uint32_t n = (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) | (uint32_t(data[2]) << 8) | data[3];
    data += 4;
    size -= 4;
    if (n > size)
        return -1;

    // Separate heap copies so ASan sees overreads of either buffer.
    std::vector<uint8_t> xex(data, data + n);
    std::vector<uint8_t> patch(data + n, data + size);
    std::vector<uint8_t> outBytes;
    XexPatcher::apply(xex.data(), xex.size(), patch.data(), patch.size(), outBytes, false);
    return 0;
}
