#include "GadgetFinder.h"
#include <iostream>
#include <cstring>
#include <algorithm>

GadgetFinder::GadgetFinder(Loader* loader, Disassembler* disasm) 
    : loader(loader), disasm(disasm) {}

std::vector<Gadget> GadgetFinder::find_gadgets(size_t max_instructions) {
    std::vector<Gadget> gadgets;
    auto sections = loader->get_sections();
    
    // Iterate over executable sections (usually .text, .plt)
    for (const auto& sec : sections) {
        if (sec.type != "CODE/DATA") continue; // Naive check, better to check flags
        if (sec.name != ".text" && sec.name != ".plt") continue; // Focus on .text

        const uint8_t* data = (const uint8_t*)sec.data;
        size_t size = sec.size;
        uint64_t vaddr = sec.vaddr;

        // Scan for 0xC3 (RET)
        // Also could scan for 0xFF 0xE0 (JMP RAX) etc. but RET is standard ROP
        for (size_t i = 0; i < size; ++i) {
            if (data[i] == 0xC3) {
                uint64_t ret_addr = vaddr + i;
                
                // Look backwards 1 to N bytes (max_instructions * approx_avg_instr_len)
                // Lets say max lookback is 15 bytes
                size_t lookback_limit = 15; 
                
                for (size_t len = 1; len <= lookback_limit; ++len) {
                    if (i < len) break;
                    
                    uint64_t gadget_start = ret_addr - len;
                    const uint8_t* gadget_code = data + (i - len);
                    
                    std::string instr_str;
                    if (validate_gadget(gadget_code, len + 1, gadget_start, instr_str)) {
                        Gadget g;
                        g.address = gadget_start;
                        g.byte_count = len + 1;
                        g.instructions = instr_str;
                        gadgets.push_back(g);
                    }
                }
            }
        }
    }
    
    // Sort by address
    std::sort(gadgets.begin(), gadgets.end(), [](const Gadget& a, const Gadget& b) {
        return a.address < b.address;
    });
    
    // Deduplicate (same instruction string) - Optional
    // Often we want unique addresses even if same logic.
    
    return gadgets;
}

bool GadgetFinder::validate_gadget(const uint8_t* data, size_t size, uint64_t vaddr, std::string& out_instr) {
    // Try to disassemble the sequence
    auto instrs = disasm->disassemble(data, size, vaddr);
    
    if (instrs.empty()) return false;
    
    // Check constraints:
    // 1. Must use all bytes (last instruction ends at data+size)
    // 2. Last instruction must be RET (already checked byte 0xC3, but ensure it decoded as RET)
    // 3. No invalid instructions inside
    
    uint64_t current_addr = vaddr;
    std::string gadget_str = "";
    
    for (size_t i = 0; i < instrs.size(); ++i) {
        if (instrs[i].address != current_addr) {
            // Gap in disassembly?
            return false;
        }
        current_addr += instrs[i].bytes.size();
        
        gadget_str += instrs[i].mnemonic + " " + instrs[i].op_str;
        if (i < instrs.size() - 1) gadget_str += " ; ";
    }
    
    if (current_addr != vaddr + size) return false; // Didn't consume exactly the bytes
    
    const auto& last = instrs.back();
    if (last.mnemonic != "ret") return false;
    if (last.bytes[0] != 0xC3) return false; // Ensure it's a near ret
    
    // Additional Filters:
    // Filter out "leave" if it's not the only instruction (messy stack)
    // Filter out complex jumps?
    
    out_instr = gadget_str;
    return true;
}
