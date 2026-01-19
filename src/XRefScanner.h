#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include <map>
#include "Loader.h"
#include "Disassembler.h"

struct XRef {
    uint64_t from_address;
    std::string type; // "CALL", "JUMP", "DATA", "LEA"
    std::string instruction;
};

class XRefScanner {
public:
    XRefScanner(Loader* loader, Disassembler* disasm);
    
    // Find references TO a specific address
    std::vector<XRef> find_xrefs(uint64_t target_address);

    // Build a map of ALL references in the .text section (Address referenced -> List of XRefs)
    std::map<uint64_t, std::vector<XRef>> scan_all_xrefs();

private:
    Loader* loader;
    Disassembler* disasm;
};
