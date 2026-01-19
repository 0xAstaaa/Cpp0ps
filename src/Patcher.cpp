#include "Patcher.h"
#include "Utils.h"
#include <iostream>
#include <fstream>
#include <algorithm>

Patcher::Patcher(Loader* loader) : loader(loader) {}

int Patcher::patch_anti_debug(const std::string& output_filename) {
    // 1. Find 'ptrace' symbol
    // 2. Find calls to it in .text
    // 3. NOP them out in the FILE (not memory)
    
    // Simple approach: Scan for call instruction opcodes + relative offset? 
    // Easier: Just find the relocation entry for ptrace and find all calls pointing to it?
    // Even easier (heuristic): Search for the byte sequence of a call to ptrace if static?
    // Since we want to be generic, let's use the symbols.
    
    // For a stripped binary, we might look for the syscall pattern:
    // mov eax, 101 (ptrace syscall on x64) ; syscall
    
    int patches = 0;
    std::string filename = loader->get_filename();
    
    // Read entire file into buffer
    std::ifstream input(filename, std::ios::binary);
    std::vector<uint8_t> buffer((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    input.close();
    
    // Strategy 1: NOP out the PLT stub for ptrace if it exists (Dynamic linking)
    auto syms = loader->get_all_symbols();
    uint64_t ptrace_plt = 0;
    
    for(const auto& s : syms) {
        if(s.name.find("ptrace") != std::string::npos && s.type == "FUNC") {
             // If it's an import, this address might be the PLT entry
             ptrace_plt = s.address;
             break;
        }
    }
    
    if (ptrace_plt != 0) {
        std::cout << YELLOW << "[*] Found ptrace symbol at 0x" << std::hex << ptrace_plt << RESET << std::endl;
        
        // Convert virtual address to file offset
        // We need a helper for VAddr -> FileOffset
        // iterate segments
        for(const auto& seg : loader->get_elf().segments) {
            if(seg->get_type() == ELFIO::PT_LOAD) {
                uint64_t vaddr = seg->get_virtual_address();
                uint64_t fsize = seg->get_file_size();
                uint64_t offset = seg->get_offset();
                
                if (ptrace_plt >= vaddr && ptrace_plt < vaddr + fsize) {
                    uint64_t file_offset = offset + (ptrace_plt - vaddr);
                    
                    // NOP out the PLT stub (usually 16 bytes)
                    // x86 NOP is 0x90
                    // But PLT is code, checking caller...
                    // Better: Find callers to ptrace_plt and NOP the CALL instruction.
                    // Implementation complexity: High without full disassembly of everything.
                    
                    // Alternative: Patch the PLT stub to just 'ret' (C3) immediately.
                    // effectively: void ptrace(...) { return; }
                    // It returns rax, usually 0 (success) or -1 (error).
                    // ptrace returning 0 is usually "success".
                    
                    // x64: xor eax, eax; ret -> 31 C0 C3
                    if (file_offset + 3 < buffer.size()) {
                        buffer[file_offset] = 0x31;
                        buffer[file_offset+1] = 0xC0;
                        buffer[file_offset+2] = 0xC3;
                        patches++;
                        std::cout << GREEN << "[+] Patched ptrace PLT stub at file offset 0x" << std::hex << file_offset << RESET << std::endl;
                    }
                }
            }
        }
    } else {
        std::cout << YELLOW << "[!] Could not find 'ptrace' symbol. Scanning for syscall pattern..." << RESET << std::endl;
        // Strategy 2: Scan for ptrace syscall (x64: rax=101/0x65, syscall=0x0F05)
        // Pattern: B8 65 00 00 00 0F 05 (mov eax, 101; syscall)
        // Or: 48 C7 C0 65 00 00 00 0F 05 (mov rax, 101; syscall)
        
        std::vector<uint8_t> pat1 = {0xB8, 0x65, 0x00, 0x00, 0x00, 0x0F, 0x05};
        
        auto it = std::search(buffer.begin(), buffer.end(), pat1.begin(), pat1.end());
        while (it != buffer.end()) {
             size_t offset = std::distance(buffer.begin(), it);
             // Patch syscall (0F 05) to NOP NOP (90 90)
             // Or better: xor eax, eax (31 C0) to return 0
             
             // The syscall is at offset + 5
             buffer[offset + 5] = 0x90; // NOP
             buffer[offset + 6] = 0x90; // NOP
             
             patches++;
             std::cout << GREEN << "[+] Patched ptrace syscall at file offset 0x" << std::hex << offset << RESET << std::endl;
             
             it = std::search(it + 1, buffer.end(), pat1.begin(), pat1.end());
        }
    }

    if (patches > 0) {
        std::ofstream output(output_filename, std::ios::binary);
        output.write((const char*)buffer.data(), buffer.size());
        output.close();
        // Make executable
        fs::permissions(output_filename, fs::perms::owner_all | fs::perms::group_read | fs::perms::others_read);
    }

    return patches;
}

bool Patcher::patch_bytes(uint64_t file_offset, const std::vector<uint8_t>& bytes, const std::string& output_filename) {
     std::string filename = loader->get_filename();
     std::ifstream input(filename, std::ios::binary);
     std::vector<uint8_t> buffer((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
     input.close();
     
     if(file_offset + bytes.size() > buffer.size()) return false;
     
     for(size_t i=0; i<bytes.size(); ++i) {
         buffer[file_offset + i] = bytes[i];
     }
     
     std::ofstream output(output_filename, std::ios::binary);
     output.write((const char*)buffer.data(), buffer.size());
     output.close();
     fs::permissions(output_filename, fs::perms::owner_all | fs::perms::group_read | fs::perms::others_read);
     
     return true;
}
