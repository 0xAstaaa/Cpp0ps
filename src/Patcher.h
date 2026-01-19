#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "Loader.h"

class Patcher {
public:
    Patcher(Loader* loader);
    
    // Attempts to NOP out calls to ptrace (anti-debug bypass)
    // Returns number of patches applied
    int patch_anti_debug(const std::string& output_filename);
    
    // Generic patch: Write bytes to offset
    bool patch_bytes(uint64_t file_offset, const std::vector<uint8_t>& bytes, const std::string& output_filename);

private:
    Loader* loader;
};
