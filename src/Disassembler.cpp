#include "Disassembler.h"
#include <iostream>
#include <algorithm>
#include <map>
#include <set>

Disassembler::Disassembler(Arch arch) {
    init_capstone(arch);
}

Disassembler::~Disassembler() {
    cs_close(&handle);
}

void Disassembler::set_arch(Arch arch) {
    cs_close(&handle);
    init_capstone(arch);
}

void Disassembler::init_capstone(Arch arch) {
    current_arch = arch;
    cs_err err;
    switch(arch) {
        case Arch::X86:
            err = cs_open(CS_ARCH_X86, CS_MODE_32, &handle);
            break;
        case Arch::X64:
            err = cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
            break;
        case Arch::ARM:
            err = cs_open(CS_ARCH_ARM, CS_MODE_ARM, &handle);
            break;
        case Arch::ARM64:
            err = cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle);
            break;
        default:
             err = cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
    }

    if (err != CS_ERR_OK) {
        std::cerr << "Failed to initialize Capstone for requested architecture" << std::endl;
        exit(1);
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
}

std::vector<Instruction> Disassembler::disassemble(const uint8_t* code, size_t code_size, uint64_t address) {
    std::vector<Instruction> instructions;
    cs_insn *insn;
    size_t count = cs_disasm(handle, code, code_size, address, 0, &insn);

    if (count > 0) {
        for (size_t i = 0; i < count; i++) {
            Instruction instr;
            instr.address = insn[i].address;
            instr.mnemonic = insn[i].mnemonic;
            instr.op_str = insn[i].op_str;
            for(int j=0; j<insn[i].size; j++) {
                instr.bytes.push_back(insn[i].bytes[j]);
            }
            
            instr.is_jump = (cs_insn_group(handle, &insn[i], CS_GRP_JUMP));
            instr.is_call = (cs_insn_group(handle, &insn[i], CS_GRP_CALL));
            instr.is_ret  = (cs_insn_group(handle, &insn[i], CS_GRP_RET));
            
            instr.target_address = 0;
            
            if (instr.is_jump || instr.is_call) {
                if (current_arch == Arch::X86 || current_arch == Arch::X64) {
                    if (insn[i].detail->x86.operands[0].type == X86_OP_IMM) {
                        instr.target_address = insn[i].detail->x86.operands[0].imm;
                    }
                } else if (current_arch == Arch::ARM64) {
                     if (insn[i].detail->arm64.operands[0].type == ARM64_OP_IMM) {
                        instr.target_address = insn[i].detail->arm64.operands[0].imm;
                    }
                }
            }

            instructions.push_back(instr);
        }
        cs_free(insn, count);
    } else {
        std::cerr << "Failed to disassemble code." << std::endl;
    }

    return instructions;
}

std::vector<BasicBlock> Disassembler::build_cfg(const std::vector<Instruction>& instructions) {
    std::vector<BasicBlock> blocks;
    if(instructions.empty()) return blocks;

    std::map<uint64_t, size_t> addr_to_index;
    for(size_t i=0; i<instructions.size(); ++i) {
        addr_to_index[instructions[i].address] = i;
    }

    std::vector<uint64_t> leaders;
    leaders.push_back(instructions[0].address);

    for (const auto& instr : instructions) {
        if (instr.is_jump && instr.target_address != 0) {
            leaders.push_back(instr.target_address);
        }
        if (instr.is_jump || instr.is_ret) {
            if (addr_to_index.find(instr.address) != addr_to_index.end()) {
                size_t next_idx = addr_to_index[instr.address] + 1;
                if (next_idx < instructions.size()) {
                    leaders.push_back(instructions[next_idx].address);
                }
            }
        }
    }

    std::sort(leaders.begin(), leaders.end());
    leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());
    
    // Quick lookup for leaders to validate fallthroughs
    std::set<uint64_t> leader_set(leaders.begin(), leaders.end());

    for (size_t i = 0; i < leaders.size(); ++i) {
        BasicBlock bb;
        bb.start_address = leaders[i];
        
        if (addr_to_index.find(bb.start_address) != addr_to_index.end()) {
            size_t idx = addr_to_index[bb.start_address];
            
            while(idx < instructions.size()) {
                bb.instructions.push_back(instructions[idx]);
                
                if (i + 1 < leaders.size() && instructions[idx].address >= leaders[i+1]) {
                     bb.instructions.pop_back(); 
                     break;
                }
                
                if (instructions[idx].is_jump || instructions[idx].is_ret) {
                    break;
                }
                
                size_t next_idx = idx + 1;
                if (next_idx < instructions.size() && leader_set.count(instructions[next_idx].address)) {
                    break;
                }
                idx++;
            }
        }
        
        if(!bb.instructions.empty()) {
            bb.end_address = bb.instructions.back().address;
            blocks.push_back(bb);
        }
    }

    // Link blocks (Safe Mode)
    for(auto& bb : blocks) {
        if(bb.instructions.empty()) continue;
        Instruction last = bb.instructions.back();
        
        if (last.is_jump) {
             if (last.target_address != 0) {
                 bb.successors.push_back(last.target_address);
             }
             
             // Conditional Fallthrough
             if (last.mnemonic != "jmp" && last.mnemonic != "b") { 
                 uint64_t next_addr = last.address + last.bytes.size();
                 // Only add if next_addr is actually a valid leader (start of a block)
                 if (leader_set.count(next_addr)) {
                     bb.successors.push_back(next_addr);
                 }
             }
        } else if (!last.is_ret) {
             // Fallthrough
             uint64_t next_addr = last.address + last.bytes.size();
             if (leader_set.count(next_addr)) {
                 bb.successors.push_back(next_addr);
             }
        }
    }

    return blocks;
}