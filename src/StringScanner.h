#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "Loader.h"
#include "Disassembler.h"

struct StringRef {
    std::string value;
    uint64_t address;
    std::vector<uint64_t> references; // Addresses of instructions referencing this string
};

class StringScanner {
public:
    StringScanner(Loader* loader);
    std::vector<StringRef> scan();

private:
    Loader* loader;
};
