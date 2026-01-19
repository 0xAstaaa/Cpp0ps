#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include "Loader.h"
#include "Disassembler.h"

struct Gadget {
    uint64_t address;
    std::string instructions;
    size_t byte_count;
};

class GadgetFinder {
public:
    GadgetFinder(Loader* loader, Disassembler* disasm);
    
    // Find ROP gadgets in executable sections
    // max_depth: how many instructions backwards to search
    std::vector<Gadget> find_gadgets(size_t max_instructions = 5);

private:
    Loader* loader;
    Disassembler* disasm;
    
    // Validate if a sequence of bytes forms a valid gadget ending in ret
    bool validate_gadget(const uint8_t* data, size_t size, uint64_t vaddr, std::string& out_instr);
};
