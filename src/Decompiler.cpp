#include "Decompiler.h"
#include "Demangler.h"
#include "Utils.h"
#include <iostream>
#include <sstream>
#include <set>
#include <algorithm>
#include <map>

Decompiler::Decompiler(Loader* loader) : loader(loader) {}

#include "Structurizer.h"
#include "Demangler.h"
#include "Utils.h"

void Decompiler::decompile_structured(const std::vector<Instruction>& instructions, std::ostream& out) {
    if (instructions.empty()) return;
    
    out << "// Decompiled with CppOps Structurizer v2 (Function Aware)\n\n";

    // 1. Build CFG for the whole section (simplification: we rely on Disassembler to split blocks correctly)
    Disassembler disasm(Arch::X64); 
    std::vector<BasicBlock> all_blocks = disasm.build_cfg(instructions);
    
    // 2. Identify Functions via Symbols
    std::map<uint64_t, std::string> func_names;
    if (loader) {
        auto symbols = loader->get_all_symbols();
        for(const auto& s : symbols) {
            if(s.type == "FUNC") func_names[s.address] = Demangler::demangle(s.name);
        }
    }
    
    // 3. Partition blocks into functions
    // A function starts at a symbol address and ends... where?
    // We'll group blocks by which "Function Entry" they are reachable from, 
    // or simply process functions by finding the block that matches the symbol address.
    
    for (auto const& [addr, name] : func_names) {
        // Find the block that starts at this address
        std::vector<BasicBlock> func_blocks;
        
        // Naive extraction: BFS/DFS from entry block until RET
        // This requires graph traversal on the full CFG.
        // For now, let's just find the START block and pass the whole CFG to the Structurizer,
        // telling it to start at a specific index.
        
        int start_index = -1;
        for(size_t i=0; i<all_blocks.size(); ++i) {
            if(all_blocks[i].start_address == addr) {
                start_index = i;
                break;
            }
        }
        
        if (start_index != -1) {
            out << "// Function: " << name << "\n";
            out << "void " << Utils::sanitize_string(name) << "() {\n";
            
            Structurizer structurizer(all_blocks);
            // Analyze starting from this function's entry
            std::shared_ptr<BlockNode> ast = structurizer.analyze(addr);
            if (ast) ast->print(out, 1);
            
            out << "}\n\n";
        }
    }
}

void Decompiler::decompile(const std::vector<Instruction>& instructions, std::ostream& out) {
    out << "/* \n * Decompiled by CppOps v1.0\n * Author: 0xAsta\n */\n\n";
    out << "#include <cstdint>\n\n";

    if (instructions.empty()) return;

    // 1. Identify all local variables across the entire instruction set
    std::set<int> stack_offsets;
    for(const auto& instr : instructions) {
        size_t rbp_pos = instr.op_str.find("rbp - 0x");
        if(rbp_pos != std::string::npos) {
            try {
                std::string sub = instr.op_str.substr(rbp_pos + 8);
                size_t end = sub.find(']');
                if(end != std::string::npos) {
                    stack_offsets.insert(std::stoi(sub.substr(0, end), nullptr, 16));
                }
            } catch(...) {}
        }
    }

    // 2. Map addresses to symbol names for function header generation
    auto symbols = loader->get_all_symbols();
    std::map<uint64_t, std::string> func_names;
    for(const auto& s : symbols) {
        if(s.type == "FUNC") func_names[s.address] = Demangler::demangle(s.name);
    }

    // 3. Decompile instructions with structure
    bool in_function = false;

    for (size_t i = 0; i < instructions.size(); ++i) {
        const auto& instr = instructions[i];

        // Start a new function if we hit a known symbol
        if (func_names.count(instr.address)) {
            if (in_function) out << "}\n\n";
            out << "// Function: " << func_names[instr.address] << "\n";
            out << "uint64_t " << Utils::sanitize_string(func_names[instr.address]) << "(...) {\n";
            
            // Declare local variables at the top of the function
            for(int off : stack_offsets) {
                out << "    uint64_t local_" << std::hex << off << "h; // [rbp - 0x" << off << "]\n";
            }
            if(!stack_offsets.empty()) out << "\n";
            in_function = true;
        }

        // If not in a function but starting .text, create a dummy
        if (!in_function && i == 0) {
            out << "void start_chain() {\n";
            in_function = true;
        }

        std::string pseudo = lift_instruction(instr);
        if (!pseudo.empty()) {
            out << "    " << pseudo << "\n";
        } else {
            // Fallback to commented ASM for complex instructions
            out << "    // " << instr.mnemonic << " " << instr.op_str << "\n";
        }
        
        // Close function on return
        if (instr.is_ret && in_function) {
            // Check if next instruction is a new function or if we should close
            if (i + 1 < instructions.size() && func_names.count(instructions[i+1].address)) {
                out << "}\n\n";
                in_function = false;
            }
        }
    }

    if (in_function) out << "}\n";
}

std::string Decompiler::lift_instruction(const Instruction& instr) {
    std::string m = instr.mnemonic;
    std::string op = instr.op_str;

    // Simplify stack access: [rbp - 0x10] -> local_10h
    size_t rbp_pos = op.find("rbp - 0x");
    if (rbp_pos != std::string::npos) {
        size_t end = op.find(']', rbp_pos);
        if (end != std::string::npos) {
            std::string off_hex = op.substr(rbp_pos + 8, end - (rbp_pos + 8));
            op.replace(rbp_pos - 1, (end - rbp_pos) + 2, "local_" + off_hex + "h");
        }
    }

    if (m == "mov") {
        size_t comma = op.find(',');
        if (comma != std::string::npos) {
            return op.substr(0, comma) + " =" + op.substr(comma + 1) + ";";
        }
    } else if (m == "add") {
        size_t comma = op.find(',');
        if (comma != std::string::npos) {
            return op.substr(0, comma) + " +=" + op.substr(comma + 1) + ";";
        }
    } else if (m == "sub") {
        size_t comma = op.find(',');
        if (comma != std::string::npos) {
            return op.substr(0, comma) + " -=" + op.substr(comma + 1) + ";";
        }
    } else if (m == "xor") {
        size_t comma = op.find(',');
        if (comma != std::string::npos) {
            std::string d = op.substr(0, comma);
            std::string s = op.substr(comma + 2);
            if (d == s) return d + " = 0;";
            return d + " ^=" + s + ";";
        }
    } else if (m == "call") {
        std::string target = op;
        uint64_t addr = 0;
        try { addr = std::stoull(target, nullptr, 16); } catch(...) {}
        
        if (loader && addr != 0) {
            std::string sym = loader->get_symbol_name(addr);
            if (!sym.empty()) target = Demangler::demangle(sym);
        }
        return target + "();";
    } else if (m == "ret") {
        return "return;";
    } else if (m == "jmp") {
        return "goto " + op + ";";
    } else if (m.find('j') == 0) { // Conditionals
        return "if (" + m + ") goto " + op + ";";
    } else if (m == "lea") {
        size_t comma = op.find(',');
        if (comma != std::string::npos) {
            return op.substr(0, comma) + " = &" + op.substr(comma + 1) + ";";
        }
    } else if (m == "cmp" || m == "test") {
        return "// " + m + " " + op;
    }

    return "";
}