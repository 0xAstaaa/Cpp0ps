#include "StringScanner.h"
#include "XRefScanner.h"
#include <iostream>
#include <cstring>
#include <algorithm>

StringScanner::StringScanner(Loader* loader) : loader(loader) {}

std::vector<StringRef> StringScanner::scan() {
    std::vector<StringRef> strings;
    
    // 1. Extract strings from .rodata
    auto rodata = loader->get_section(".rodata");
    if (!rodata) return strings;

    const char* data = rodata->data;
    uint64_t size = rodata->size;
    uint64_t vaddr = rodata->vaddr;

    std::string current_str;
    uint64_t current_start = 0;

    for (uint64_t i = 0; i < size; ++i) {
        char c = data[i];
        if (c >= 0x20 && c <= 0x7E) { // Printable ASCII
            if (current_str.empty()) current_start = vaddr + i;
            current_str += c;
        } else {
            if (current_str.length() >= 4) { // Minimum string length 4
                StringRef ref;
                ref.value = current_str;
                ref.address = current_start;
                strings.push_back(ref);
            }
            current_str.clear();
        }
    }

    // 2. Scan code for references
    XRefScanner xref_scanner(loader, nullptr); // Disassembler not needed for internal XRef scan
    auto all_xrefs = xref_scanner.scan_all_xrefs();
    
    for(auto& str : strings) {
        if (all_xrefs.count(str.address)) {
            for(const auto& xref : all_xrefs[str.address]) {
                str.references.push_back(xref.from_address);
            }
        }
    }

    return strings;
}
