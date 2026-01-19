#include <iostream>
#include <vector>
#include <string>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <filesystem>
#include <limits>
#include "Loader.h"
#include "Disassembler.h"

namespace fs = std::filesystem;
#include "Decompiler.h"
#include "Demangler.h"
#include "RTTIScanner.h"
#include "StringScanner.h"
#include "PatternScanner.h"
#include "XRefScanner.h"
#include "GadgetFinder.h"
#include "Patcher.h"
#include "Utils.h"
#include "Emulator.h"

// Author: 0xAsta

void print_help() {
    std::cout << "CppOps v1.3 - Professional C++ Binary Analysis Suite" << std::endl;
    std::cout << "Author: 0xAsta" << std::endl;
    std::cout << "Usage: CppOps <binary> [options]" << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  --interactive         Start interactive shell" << std::endl;
    std::cout << "  --demangle <sym>      Demangle a symbol" << std::endl;
    std::cout << "  --decompile           Decompile the binary" << std::endl;
    std::cout << "  -o <file>             Output decompiled code to file" << std::endl;
    std::cout << "  --arch <arch>         Set architecture (x86, x64, arm, arm64). Default: x64" << std::endl;
}

Arch parse_arch(const std::string& str) {
    if (str == "x86") return Arch::X86;
    if (str == "x64") return Arch::X64;
    if (str == "arm") return Arch::ARM;
    if (str == "arm64") return Arch::ARM64;
    return Arch::X64;
}

void interactive_shell(Loader& loader, Arch initial_arch) {
    std::cout << BOLD << CYAN << "CppOps Interactive Shell (Author: 0xAsta). Type 'help' for commands." << RESET << std::endl;
    
    Disassembler disasm(initial_arch);
    Decompiler decomp(&loader);
    
    std::string line;
    while (true) {
        std::cout << BOLD << GREEN << "CppOps> " << RESET;
        if (!std::getline(std::cin, line)) break;
        if (line == "exit" || line == "quit") break;
        
        std::vector<std::string> args = Utils::split(line, ' ');
        if (args.empty()) continue;
        std::string cmd = args[0];

        if (cmd == "help") {
            // ... (keep existing help)
            std::cout << "Commands:\n"
                      << "  info                 - Show binary info & security\n"
                      << "  arch <type>          - Set architecture (x86, x64, arm, arm64)\n"
                      << "  scan <bytes>         - Find pattern (e.g. scan 55 48 89 E5)\n"
                      << "  save <file.cpp>      - Decompile and save\n"
                      << "  hex <addr> <size>    - Hex dump\n"
                      << "  xref <addr>          - Find references to address\n"
                      << "  gadgets [max_instr]  - Find ROP gadgets\n"
                      << "  patch <type> <out>   - Apply patch (types: antidebug)\n"
                      << "  struct               - Decompile with Control Flow Structuring (Experimental)\n"
                      << "  disasm <addr> <cnt>  - Disassemble\n"
                      << "  analyze <addr> <cnt> - Emulate and analyze\n"
                      << "  rtti, sections, symbols, strings, deps, cfg, decompile\n";
            continue;
        }
        else if (cmd == "xref") {
            if(args.size() < 2) { std::cout << "Usage: xref <addr>" << std::endl; continue; }
            uint64_t addr = std::stoull(args[1], nullptr, 16);
            XRefScanner scanner(&loader, &disasm);
            auto refs = scanner.find_xrefs(addr);
            if(refs.empty()) std::cout << "No references found." << std::endl;
            for(const auto& xref : refs) {
                std::cout << "  0x" << std::hex << xref.from_address << " (" << xref.type << "): " << xref.instruction << std::endl;
            }
        }
        else if (cmd == "gadgets") {
            int max_instr = 5;
            if(args.size() > 1) max_instr = std::stoi(args[1]);
            GadgetFinder finder(&loader, &disasm);
            auto gadgets = finder.find_gadgets(max_instr);
            std::cout << "Found " << std::dec << gadgets.size() << " gadgets." << std::endl;
            int count = 0;
            for(const auto& g : gadgets) {
                if(count++ > 20) { std::cout << "... (use 'gadgets' with filters in future)" << std::endl; break; }
                std::cout << "  0x" << std::hex << g.address << ": " << g.instructions << std::endl;
            }
        }
        else if (cmd == "struct") {
             auto sec = loader.get_section(".text");
             if(sec) {
                 auto instrs = disasm.disassemble((const uint8_t*)sec->data, sec->size, sec->vaddr);
                 decomp.decompile_structured(instrs, std::cout);
             }
        }
        else if (cmd == "patch") {
            if(args.size() < 3) { std::cout << RED << "Usage: patch <type> <output_file>" << RESET << std::endl; continue; }
            std::string type = args[1];
            std::string outfile = args[2];
            Patcher patcher(&loader);
            
            if (type == "antidebug") {
                int count = patcher.patch_anti_debug(outfile);
                if(count > 0) std::cout << GREEN << "Applied " << count << " patches. Saved to " << outfile << RESET << std::endl;
                else std::cout << YELLOW << "No anti-debug patterns found." << RESET << std::endl;
            } else {
                 std::cout << RED << "Unknown patch type." << RESET << std::endl;
            }
        }
        else if (cmd == "arch") {
            if(args.size() < 2) { std::cout << RED << "Usage: arch <type>" << RESET << std::endl; continue; }
            Arch a = parse_arch(args[1]);
            disasm.set_arch(a);
            std::cout << "Architecture set to " << args[1] << std::endl;
        }
        else if (cmd == "scan") {
            if(args.size() < 2) { std::cout << RED << "Usage: scan <pattern string>" << RESET << std::endl; continue; }
            std::string pat;
            for(size_t i=1; i<args.size(); ++i) pat += args[i] + " ";
            pat.pop_back(); // remove last space
            
            auto sec = loader.get_section(".text");
            uint64_t found = PatternScanner::scan_section(sec, pat);
            if(found) std::cout << GREEN << "Pattern found at: 0x" << std::hex << found << RESET << std::endl;
            else std::cout << YELLOW << "Pattern not found." << RESET << std::endl;
        }
        else if (cmd == "save") {
            if(args.size() < 2) { std::cout << "Usage: save <filename>" << std::endl; continue; }
            std::string outfile = args[1];
            auto sec = loader.get_section(".text");
            if(sec) {
                auto instrs = disasm.disassemble((const uint8_t*)sec->data, sec->size, sec->vaddr);
                std::ofstream f(outfile);
                if(f.is_open()) {
                    decomp.decompile(instrs, f);
                    std::cout << "Saved decompiled code to " << outfile << std::endl;
                } else {
                    std::cout << "Error opening file " << outfile << std::endl;
                }
            } else {
                 std::cout << "No .text section found." << std::endl;
            }
        }
        else if (cmd == "info") {
             std::cout << loader.get_file_header_info() << std::endl;
             std::cout << "Security: " << loader.check_security().summary << std::endl;
        } 
        else if (cmd == "deps") {
            auto deps = loader.get_dependencies();
            if (deps.empty()) std::cout << "No dependencies found." << std::endl;
            for(const auto& d : deps) std::cout << "  " << d << std::endl;
        }
        else if (cmd == "sections") {
            for (const auto& sec : loader.get_sections()) {
                std::cout << "  " << std::left << std::setw(20) << sec.name 
                          << " Size: 0x" << std::hex << sec.size 
                          << " Entropy: " << std::fixed << std::setprecision(2) << sec.entropy 
                          << " Type: " << sec.type << std::endl;
            }
        }
        else if (cmd == "hex") {
            if(args.size() < 3) { std::cout << "Usage: hex <addr> <size>" << std::endl; continue; }
            uint64_t addr = std::stoull(args[1], nullptr, 16);
            size_t size = std::stoull(args[2]);
            
            const BinarySection* target = nullptr;
            for(const auto& sec : loader.get_sections()) {
                if(addr >= sec.vaddr && addr < sec.vaddr + sec.size) {
                    target = &sec;
                    break;
                }
            }
            if(target) {
                size_t offset = addr - target->vaddr;
                size_t avail = target->size - offset;
                size_t read_size = std::min(size, avail);
                std::cout << Utils::hex_dump(target->data + offset, read_size) << std::endl;
            } else {
                std::cout << "Address not mapped." << std::endl;
            }
        }
        else if (cmd == "disasm") {
            if(args.size() < 3) { std::cout << "Usage: disasm <addr> <count>" << std::endl; continue; }
            uint64_t addr = std::stoull(args[1], nullptr, 16);
            int count = std::stoi(args[2]);
            
            const BinarySection* target = nullptr;
            for(const auto& sec : loader.get_sections()) {
                if(addr >= sec.vaddr && addr < sec.vaddr + sec.size) {
                    target = &sec;
                    break;
                }
            }
            
            if(target) {
                size_t offset = addr - target->vaddr;
                // Disassemble a chunk (heuristic size: count * 15 bytes max per instr)
                size_t chunk_size = std::min((size_t)count * 15, target->size - offset);
                auto instrs = disasm.disassemble((const uint8_t*)target->data + offset, chunk_size, addr);
                
                int shown = 0;
                for(const auto& instr : instrs) {
                    if (shown++ >= count) break;
                    std::cout << "0x" << std::hex << instr.address << ":\t" << instr.mnemonic << "\t" << instr.op_str << std::endl;
                }
            } else {
                 std::cout << "Address not mapped." << std::endl;
            }
        }
        else if (cmd == "analyze") {
            if(args.size() < 3) { std::cout << "Usage: analyze <addr> <count>" << std::endl; continue; }
            uint64_t addr = std::stoull(args[1], nullptr, 16);
            int count = std::stoi(args[2]);
            
            const BinarySection* target = nullptr;
            for(const auto& sec : loader.get_sections()) {
                if(addr >= sec.vaddr && addr < sec.vaddr + sec.size) {
                    target = &sec;
                    break;
                }
            }
            if(target) {
                size_t offset = addr - target->vaddr;
                size_t chunk_size = std::min((size_t)count * 15, target->size - offset);
                auto instrs = disasm.disassemble((const uint8_t*)target->data + offset, chunk_size, addr);
                if ((int)instrs.size() > count) instrs.resize(count);
                
                Emulator emu(&loader);
                emu.emulate(instrs);
                auto findings = emu.get_findings();
                
                std::cout << "Emulation Analysis Report:" << std::endl;
                if (findings.empty()) std::cout << "  No interesting constant comparisons found." << std::endl;
                for(const auto& f : findings) {
                    std::cout << "  0x" << std::hex << f.address << ": " << f.reg << " " << f.type << " 0x" << f.value;
                    if (f.value > 32 && f.value < 127) std::cout << " ('" << (char)f.value << "')";
                    std::cout << std::endl;
                }
            } else {
                std::cout << "Address not mapped." << std::endl;
            }
        }
        else if (cmd == "symbols") {
            auto syms = loader.get_all_symbols();
            for(const auto& s : syms) {
                std::cout << "  0x" << std::hex << s.address << " " << s.type << " " << Demangler::demangle(s.name) << std::endl;
            }
        }
        else if (cmd == "rtti") {
            RTTIScanner scanner(&loader);
            auto classes = scanner.scan();
            if (classes.empty()) std::cout << "No RTTI information found." << std::endl;
            for(const auto& cls : classes) {
                std::cout << "Found Class: " << cls.demangled_name << " (VTable: 0x" << std::hex << cls.vtable_addr << ")";
                if(cls.typeinfo_addr) std::cout << " (TypeInfo: 0x" << std::hex << cls.typeinfo_addr << ")";
                std::cout << std::endl;
            }
        }
        else if (cmd == "strings") {
            StringScanner scanner(&loader);
            auto strs = scanner.scan();
            size_t min_len = 4;
            if(args.size() > 1) min_len = std::stoi(args[1]);
            
            for(const auto& s : strs) {
                if (s.value.length() >= min_len)
                    std::cout << "0x" << std::hex << s.address << ": " << s.value << std::endl;
            }
        }
        else if (cmd == "write") {
            if(args.size() < 3) { std::cout << "Usage: write <addr> <hex_bytes>" << std::endl; continue; }
            uint64_t addr = std::stoull(args[1], nullptr, 16);
            std::vector<uint8_t> bytes;
            for(size_t i=2; i<args.size(); ++i) {
                bytes.push_back((uint8_t)std::stoul(args[i], nullptr, 16));
            }
            
            const BinarySection* target = nullptr;
            for(const auto& sec : loader.get_sections()) {
                if(addr >= sec.vaddr && addr < sec.vaddr + sec.size) {
                    target = &sec;
                    break;
                }
            }
            
            if(target) {
                size_t offset = addr - target->vaddr;
                // Dangerous: casting away const to patch in memory
                uint8_t* raw_data = const_cast<uint8_t*>((const uint8_t*)target->data);
                for(size_t i=0; i<bytes.size(); ++i) {
                    if (offset + i < target->size) {
                        raw_data[offset + i] = bytes[i];
                    }
                }
                std::cout << "Wrote " << std::dec << bytes.size() << " bytes to 0x" << std::hex << addr << std::endl;
            } else {
                std::cout << "Address not mapped." << std::endl;
            }
        }
        else if (cmd == "cfg") {
             if(args.size() < 4) { std::cout << "Usage: cfg <addr> <count> <out.dot>" << std::endl; continue; }
             uint64_t addr = std::stoull(args[1], nullptr, 16);
             int count = std::stoi(args[2]);
             std::string outfile = args[3];
             
             const BinarySection* target = nullptr;
             for(const auto& sec : loader.get_sections()) {
                if(addr >= sec.vaddr && addr < sec.vaddr + sec.size) {
                    target = &sec;
                    break;
                }
             }
             
             if(target) {
                 size_t offset = addr - target->vaddr;
                 size_t chunk_size = std::min((size_t)count * 15, target->size - offset);
                 auto instrs = disasm.disassemble((const uint8_t*)target->data + offset, chunk_size, addr);
                 if ((int)instrs.size() > count) instrs.resize(count);
                 
                 auto blocks = disasm.build_cfg(instrs);
                 
                 std::ofstream dot(outfile);
                 if (dot.is_open()) {
                     dot << "digraph CFG {\n";
                     dot << "  node [shape=box, fontname=\"Courier\"];\n";
                     
                     for(const auto& bb : blocks) {
                         dot << "  block_" << std::hex << bb.start_address << " [label=\"0x" << bb.start_address << ":\\n";
                         for(const auto& instr : bb.instructions) {
                             // Escape quotes
                             std::string mn = instr.mnemonic;
                             std::string op = instr.op_str;
                             dot << mn << " " << op << "\\l";
                         }
                         dot << "\"];\n";
                         
                         for(auto succ : bb.successors) {
                             dot << "  block_" << std::hex << bb.start_address << " -> block_" << succ << ";\n";
                         }
                     }
                     dot << "}\n";
                     std::cout << "CFG written to " << outfile << std::endl;
                 } else {
                     std::cout << "Failed to open output file." << std::endl;
                 }
             } else {
                 std::cout << "Address not mapped." << std::endl;
             }
        }
        else if (cmd == "decompile") {
             auto sec = loader.get_section(".text");
             if(sec) {
                 auto instrs = disasm.disassemble((const uint8_t*)sec->data, sec->size, sec->vaddr);
                 decomp.decompile(instrs, std::cout);
             }
        }
        else if (cmd == "demangle") {
            if(args.size() > 1)
                std::cout << Demangler::demangle(args[1]) << std::endl;
        }
        else {
            std::cout << "Unknown command." << std::endl;
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_help();
        return 1;
    }

    std::string arg1 = argv[1];

    if (arg1 == "--demangle") {
        if(argc < 3) {
            std::cerr << "Error: Missing symbol to demangle" << std::endl;
            return 1;
        }
        std::cout << Demangler::demangle(argv[2]) << std::endl;
        return 0;
    }

    std::string filename = arg1;

    // Check if directory
    if (fs::is_directory(filename)) {
        std::cout << BLUE << "Directory detected. Scanning for ELF files..." << RESET << std::endl;
        std::vector<std::string> files;
        for (const auto& entry : fs::recursive_directory_iterator(filename)) {
            if (entry.is_regular_file()) {
                // Quick check for ELF magic
                std::ifstream f(entry.path(), std::ios::binary);
                char magic[4];
                f.read(magic, 4);
                if (f && magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
                    files.push_back(entry.path().string());
                }
            }
        }
        
        if (files.empty()) {
             std::cerr << RED << "No ELF files found in directory." << RESET << std::endl;
             return 1;
        }
        
        std::cout << "Found " << files.size() << " ELF binaries:\n";
        for(size_t i=0; i<files.size(); ++i) {
            std::cout << "[" << i << "] " << files[i] << "\n";
        }
        std::cout << "Select file [0-" << files.size()-1 << "]: ";
        int choice;
        std::cin >> choice;
        if(choice >= 0 && choice < files.size()) {
            filename = files[choice];
            // Clear cin buffer
             std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        } else {
             std::cerr << RED << "Invalid selection." << RESET << std::endl;
             return 1;
        }
    }

    Loader loader(filename);
    if (!loader.load()) {
        return 1;
    }

    // Arch detection (basic)
    Arch arch = Arch::X64; // default
    if (loader.get_elf().get_machine() == ELFIO::EM_386) arch = Arch::X86;
    if (loader.get_elf().get_machine() == ELFIO::EM_AARCH64) arch = Arch::ARM64;
    if (loader.get_elf().get_machine() == ELFIO::EM_ARM) arch = Arch::ARM;

    // Check for CLI arch override
    for(int i=2; i<argc; i++) {
        if(std::string(argv[i]) == "--arch" && i+1 < argc) {
            arch = parse_arch(argv[i+1]);
        }
    }

    if (argc > 2 && std::string(argv[2]) == "--interactive") {
        interactive_shell(loader, arch);
        return 0;
    }

    Disassembler disasm(arch);
    Decompiler decomp(&loader);

    std::string mode = "info";
    if (argc > 2) mode = argv[2];

    if (mode == "--disasm" || mode == "--decompile") {
        auto text = loader.get_section(".text");
        if(!text) { std::cerr << "No .text" << std::endl; return 1; }
        
        auto instructions = disasm.disassemble((const uint8_t*)text->data, text->size, text->vaddr);

        if (mode == "--disasm") {
            for(const auto& instr : instructions) {
                std::cout << "0x" << std::hex << instr.address << ":\t" << instr.mnemonic << "\t" << instr.op_str << std::endl;
            }
        } else {
            std::string outfile = "";
            for(int i=3; i<argc; i++) {
                if(std::string(argv[i]) == "-o" && i+1 < argc) {
                    outfile = argv[i+1];
                }
            }
            
            if(!outfile.empty()) {
                std::ofstream f(outfile);
                if(f.is_open()) {
                    decomp.decompile(instructions, f);
                    std::cout << "Decompiled code saved to " << outfile << std::endl;
                } else {
                    std::cerr << "Failed to open output file: " << outfile << std::endl;
                    return 1;
                }
            } else {
                decomp.decompile(instructions, std::cout);
            }
        }
    } else {
        std::cout << "Entry: 0x" << std::hex << loader.get_entry_point() << std::endl;
    }

    return 0;
}
