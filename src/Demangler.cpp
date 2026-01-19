#include "Demangler.h"
#include <cxxabi.h>
#include <memory>
#include <cstdlib>

std::string Demangler::demangle(const std::string& mangled_name) {
    int status = -1;
    std::unique_ptr<char, void(*)(void*)> res {
        abi::__cxa_demangle(mangled_name.c_str(), NULL, NULL, &status),
        std::free
    };
    return (status == 0) ? res.get() : mangled_name;
}
