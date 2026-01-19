#include "PatternScanner.h"
#include <sstream>
#include <iomanip>
#include <vector>

uint64_t PatternScanner::find_pattern(const uint8_t* data, size_t size, const std::string& pattern) {
    std::vector<int> bytes;
    std::stringstream ss(pattern);
    std::string byte_str;

    while (ss >> byte_str) {
        if (byte_str == "?" || byte_str == "??") {
            bytes.push_back(-1); // Wildcard
        } else {
            bytes.push_back(std::stoi(byte_str, nullptr, 16));
        }
    }

    for (size_t i = 0; i < size - bytes.size(); ++i) {
        bool found = true;
        for (size_t j = 0; j < bytes.size(); ++j) {
            if (bytes[j] != -1 && bytes[j] != data[i + j]) {
                found = false;
                break;
            }
        }
        if (found) {
            return i;
        }
    }
    return -1;
}

uint64_t PatternScanner::scan_section(const BinarySection* sec, const std::string& pattern) {
    if (!sec || !sec->data) return 0;
    uint64_t offset = find_pattern((const uint8_t*)sec->data, sec->size, pattern);
    if (offset != (uint64_t)-1) {
        return sec->vaddr + offset;
    }
    return 0;
}
