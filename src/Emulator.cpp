#include "Emulator.h"
#include "Utils.h"
#include <sstream>
#include <algorithm>

Emulator::Emulator(const Loader* l) : loader(l) {}

void Emulator::reset() {
    registers.clear();
    findings.clear();
    memory.clear();
}

uint64_t Emulator::get_reg_value(const std::string& reg) {
    // Normalize register names (e.g., eax -> rax, al -> rax logic is complex, simplifying)
    // Simple 64-bit mapping for now
    std::string r = reg;
    if (r == "eax" || r == "ax" || r == "al") r = "rax";
    if (r == "ebx" || r == "bx" || r == "bl") r = "rbx";
    if (r == "ecx" || r == "cx" || r == "cl") r = "rcx";
    if (r == "edx" || r == "dx" || r == "dl") r = "rdx";
    
    if (registers.find(r) != registers.end()) {
        return registers[r].value;
    }
    return 0; // Default unknown
}

void Emulator::set_reg_value(const std::string& reg, uint64_t val) {
    std::string r = reg;
    if (r == "eax" || r == "ax" || r == "al") r = "rax";
    if (r == "ebx" || r == "bx" || r == "bl") r = "rbx";
    if (r == "ecx" || r == "cx" || r == "cl") r = "rcx";
    if (r == "edx" || r == "dx" || r == "dl") r = "rdx";
    
    registers[r].value = val;
    registers[r].is_known = true;
}

bool Emulator::is_register(const std::string& op) {
    if (op.empty()) return false;
    // Basic check
    return op[0] == 'r' || op[0] == 'e' || (op.size() == 2 && op[1] == 'l') || (op.size() == 2 && op[1] == 'x');
}

std::string Emulator::get_reg_name(const std::string& op) {
    return op; // Cleanup if needed
}

bool Emulator::parse_operand(const std::string& op, uint64_t& out_val) {
    if (op.empty()) return false;
    
    // Check if immediate
    if (isdigit(op[0]) || (op.size() > 1 && op[0] == '-' && isdigit(op[1]))) {
        try {
            out_val = std::stoull(op, nullptr, 0);
            return true;
        } catch (...) {}
    }
    // Hex
    if (op.find("0x") == 0) {
        try {
            out_val = std::stoull(op, nullptr, 16);
            return true;
        } catch (...) {}
    }

    // Check if register
    if (is_register(op)) {
        out_val = get_reg_value(op);
        // We return true even if unknown (0), as this is a simple emulator
        // Ideally we should return false if unknown.
        std::string r = op;
        if (r == "eax" || r == "ax" || r == "al") r = "rax";
        if (registers.count(r) && registers[r].is_known) return true;
        return false;
    }
    
    return false;
}

void Emulator::emulate(const std::vector<Instruction>& instructions) {
    for (const auto& instr : instructions) {
        std::string m = instr.mnemonic;
        std::string ops = instr.op_str;
        auto parts = Utils::split(ops, ',');
        for(auto& p : parts) {
            // Trim
            while(!p.empty() && isspace(p[0])) p.erase(0,1);
            while(!p.empty() && isspace(p.back())) p.pop_back();
        }

        if (m == "mov") {
            if (parts.size() == 2) {
                uint64_t val;
                if (parse_operand(parts[1], val)) {
                    set_reg_value(parts[0], val);
                } else if (parts[1].find("ptr") != std::string::npos) {
                     // Memory load - very basic support
                     // e.g. qword ptr [rip + 0x123]
                     // We only handle simple RIP relative for now for constant loading
                     size_t rip_pos = parts[1].find("rip");
                     size_t plus_pos = parts[1].find("+");
                     if (rip_pos != std::string::npos && plus_pos != std::string::npos) {
                         std::string offset_str = parts[1].substr(plus_pos + 1);
                         offset_str.pop_back(); // remove ']'
                         try {
                             uint64_t offset = std::stoull(offset_str, nullptr, 0);
                             uint64_t target = instr.address + instr.bytes.size() + offset; // Approximate RIP
                             // Actually RIP is usually next instruction addr.
                             // Capstone RIP relative is usually printed as [rip + 0xdisp] where 0xdisp is offset
                             
                             // Let's rely on checking if we can read loader memory at that target
                             // But we need exact address.
                             // For now, let's just ignore memory loads unless they are trivial
                         } catch(...) {}
                     }
                }
            }
        }
        else if (m == "add") {
            if (parts.size() == 2) {
                uint64_t val;
                if (parse_operand(parts[1], val)) {
                    set_reg_value(parts[0], get_reg_value(parts[0]) + val);
                }
            }
        }
        else if (m == "sub") {
            if (parts.size() == 2) {
                uint64_t val;
                if (parse_operand(parts[1], val)) {
                    set_reg_value(parts[0], get_reg_value(parts[0]) - val);
                }
            }
        }
        else if (m == "xor") {
            if (parts.size() == 2) {
                uint64_t val;
                if (parse_operand(parts[1], val)) {
                    set_reg_value(parts[0], get_reg_value(parts[0]) ^ val);
                }
            }
        }
        else if (m == "cmp") {
            if (parts.size() == 2) {
                // cmp reg, imm
                uint64_t val;
                if (parse_operand(parts[1], val)) {
                    // Store finding
                    findings.push_back({instr.address, parts[0], val, "=="});
                }
            }
        }
    }
}
