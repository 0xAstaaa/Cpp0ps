#include "XRefScanner.h"
#include <iostream>
#include <capstone/capstone.h>

XRefScanner::XRefScanner(Loader* loader, Disassembler* disasm) 
    : loader(loader), disasm(disasm) {}

std::vector<XRef> XRefScanner::find_xrefs(uint64_t target_address) {
    std::vector<XRef> xrefs;
    auto section = loader->get_section(".text");
    if (!section) return xrefs;

    // Determine architecture from ELF
    csh handle;
    cs_mode mode = CS_MODE_64;
    cs_arch arch = CS_ARCH_X86;

    if (loader->get_elf().get_machine() == ELFIO::EM_386) {
        mode = CS_MODE_32;
    } else if (loader->get_elf().get_machine() == ELFIO::EM_ARM) {
        arch = CS_ARCH_ARM;
        mode = CS_MODE_ARM;
    } else if (loader->get_elf().get_machine() == ELFIO::EM_AARCH64) {
        arch = CS_ARCH_ARM64;
        mode = CS_MODE_ARM;
    }

    if (cs_open(arch, mode, &handle) != CS_ERR_OK) {
        return xrefs;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    cs_insn *insn;
    size_t count = cs_disasm(handle, (const uint8_t*)section->data, section->size, section->vaddr, 0, &insn);

    if (count > 0) {
        for (size_t i = 0; i < count; i++) {
            bool found = false;
            std::string ref_type = "UNKNOWN";

            // Check details
            if (insn[i].detail) {
                // X86
                if (arch == CS_ARCH_X86) {
                    for (int j = 0; j < insn[i].detail->x86.op_count; j++) {
                        cs_x86_op* op = &(insn[i].detail->x86.operands[j]);
                        
                        // Immediate value (e.g. push 0x401000)
                        if (op->type == X86_OP_IMM) {
                            if ((uint64_t)op->imm == target_address) {
                                found = true;
                                ref_type = "IMM";
                            }
                        }
                        // Memory reference (e.g. mov rax, [0x401000] or lea rax, [rip + disp])
                        else if (op->type == X86_OP_MEM) {
                            // Absolute
                            if (op->mem.base == X86_REG_INVALID && (uint64_t)op->mem.disp == target_address) {
                                found = true;
                                ref_type = "MEM_ABS";
                            }
                            // RIP-relative
                            else if (op->mem.base == X86_REG_RIP) {
                                uint64_t target = insn[i].address + insn[i].size + op->mem.disp;
                                if (target == target_address) {
                                    found = true;
                                    ref_type = "MEM_RIP";
                                }
                            }
                        }
                    }
                }
                // ARM/ARM64 could be added here
            }

            // Fallback: Check if target address is in op_str (simple text search for verification)
            // if (!found) { ... }

            if (found) {
                XRef xref;
                xref.from_address = insn[i].address;
                xref.instruction = std::string(insn[i].mnemonic) + " " + std::string(insn[i].op_str);
                
                // Refine Type
                if (cs_insn_group(handle, &insn[i], CS_GRP_CALL)) ref_type = "CALL";
                else if (cs_insn_group(handle, &insn[i], CS_GRP_JUMP)) ref_type = "JUMP";
                else if (std::string(insn[i].mnemonic) == "lea") ref_type = "LEA";
                else if (ref_type == "UNKNOWN") ref_type = "DATA"; // mov, etc.

                xref.type = ref_type;
                xrefs.push_back(xref);
            }
        }
        cs_free(insn, count);
    }
    cs_close(&handle);

    return xrefs;
}

std::map<uint64_t, std::vector<XRef>> XRefScanner::scan_all_xrefs() {
    std::map<uint64_t, std::vector<XRef>> global_xrefs;
    auto section = loader->get_section(".text");
    if (!section) return global_xrefs;

    csh handle;
    cs_mode mode = CS_MODE_64;
    cs_arch arch = CS_ARCH_X86;

    if (loader->get_elf().get_machine() == ELFIO::EM_386) {
        mode = CS_MODE_32;
    } else if (loader->get_elf().get_machine() == ELFIO::EM_ARM) {
        arch = CS_ARCH_ARM;
        mode = CS_MODE_ARM;
    } else if (loader->get_elf().get_machine() == ELFIO::EM_AARCH64) {
        arch = CS_ARCH_ARM64;
        mode = CS_MODE_ARM;
    }

    if (cs_open(arch, mode, &handle) != CS_ERR_OK) {
        return global_xrefs;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    cs_insn *insn;
    size_t count = cs_disasm(handle, (const uint8_t*)section->data, section->size, section->vaddr, 0, &insn);

    if (count > 0) {
        for (size_t i = 0; i < count; i++) {
            uint64_t target = 0;
            bool found = false;
            std::string ref_type = "UNKNOWN";

            if (insn[i].detail) {
                if (arch == CS_ARCH_X86) {
                    for (int j = 0; j < insn[i].detail->x86.op_count; j++) {
                        cs_x86_op* op = &(insn[i].detail->x86.operands[j]);
                        
                        if (op->type == X86_OP_IMM) {
                            target = (uint64_t)op->imm;
                            ref_type = "IMM";
                            found = true;
                        } else if (op->type == X86_OP_MEM) {
                            if (op->mem.base == X86_REG_INVALID) {
                                target = (uint64_t)op->mem.disp;
                                ref_type = "MEM_ABS";
                                found = true;
                            } else if (op->mem.base == X86_REG_RIP) {
                                target = insn[i].address + insn[i].size + op->mem.disp;
                                ref_type = "MEM_RIP";
                                found = true;
                            }
                        }
                        
                        if (found) {
                            XRef xref;
                            xref.from_address = insn[i].address;
                            xref.instruction = std::string(insn[i].mnemonic) + " " + std::string(insn[i].op_str);
                            
                            if (cs_insn_group(handle, &insn[i], CS_GRP_CALL)) ref_type = "CALL";
                            else if (cs_insn_group(handle, &insn[i], CS_GRP_JUMP)) ref_type = "JUMP";
                            else if (std::string(insn[i].mnemonic) == "lea") ref_type = "LEA";
                            
                            xref.type = ref_type;
                            global_xrefs[target].push_back(xref);
                            
                            found = false; // Reset for next operand
                        }
                    }
                }
            }
        }
        cs_free(insn, count);
    }
    cs_close(&handle);

    return global_xrefs;
}
