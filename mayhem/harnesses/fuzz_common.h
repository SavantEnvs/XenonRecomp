// Shared scratch-directory helpers for the XenonRecomp harnesses.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <unistd.h>

// One private scratch dir per process under $TMPDIR (default /tmp).
static const std::string& FuzzScratchDir()
{
    static std::string dir = [] {
        const char* tmp = getenv("TMPDIR");
        std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/xenonrecomp-fuzz-XXXXXX";
        if (!mkdtemp(tmpl.data()))
        {
            perror("mkdtemp");
            abort();
        }
        return tmpl;
    }();
    return dir;
}

static void FuzzWriteFile(const std::string& path, const void* data, size_t size)
{
    FILE* f = fopen(path.c_str(), "wb");
    if (!f)
    {
        perror(path.c_str());
        abort();
    }
    if (size)
        fwrite(data, 1, size, f);
    fclose(f);
}
