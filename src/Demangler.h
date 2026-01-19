#pragma once
#include <string>

class Demangler {
public:
    static std::string demangle(const std::string& mangled_name);
};
