#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "Loader.h"

class PatternScanner {
public:
    // Finds first occurrence of pattern. Pattern format: "55 48 89 E5 ? ?"
    static uint64_t find_pattern(const uint8_t* data, size_t size, const std::string& pattern);
    
    // Scan entire section
    static uint64_t scan_section(const BinarySection* sec, const std::string& pattern);
};
