#pragma once
#include <vector>
#include <string>
#include "Loader.h"

struct ClassInfo {
    std::string mangled_name;
    std::string demangled_name;
    uint64_t vtable_addr;
    uint64_t typeinfo_addr;
};

class RTTIScanner {
public:
    RTTIScanner(Loader* loader);
    std::vector<ClassInfo> scan();

private:
    Loader* loader;
};
