// XDBFWrapper (XenonUtils/xdbf_wrapper.cpp): the XDBF title-data reader recomp projects use to pull
// achievements, strings and images out of a game's SPA resource.
#include <cstdint>
#include <vector>
#include "xdbf_wrapper.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> buf(data, data + size);
    XDBFWrapper xdbf(buf.data(), buf.size());
    if (!xdbf.pBuffer)
        return 0;

    size_t total = 0;
    for (auto lang : { XDBF_LANGUAGE_ENGLISH, XDBF_LANGUAGE_JAPANESE })
    {
        for (auto& a : xdbf.GetAchievements(lang))
            total += a.Name.size() + a.UnlockedDesc.size() + a.LockedDesc.size() + a.ImageBufferSize;
        total += xdbf.GetString(lang, 1).size();
    }
    uint16_t id = size >= 2 ? uint16_t(data[size - 2] << 8 | data[size - 1]) : 0;
    total += xdbf.GetAchievement(XDBF_LANGUAGE_ENGLISH, id).Name.size();
    auto block = xdbf.GetResource(XDBF_SPA_NAMESPACE_METADATA, 0x58535443 /* XSTC */);
    if (block)
        total += block.BufferSize;
    volatile size_t sink = total;
    (void)sink;
    return 0;
}
