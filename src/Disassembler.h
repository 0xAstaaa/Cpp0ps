#pragma once
#include <string>
#include <vector>
#include <capstone/capstone.h>
#include "Loader.h"

struct Instruction {
    uint64_t address;
    std::string mnemonic;
    std::string op_str;
    std::vector<uint8_t> bytes;
    
    // Analysis fields
    bool is_jump;
    bool is_call;
    bool is_ret;
    uint64_t target_address; // For direct jumps/calls
};

struct BasicBlock {
    uint64_t start_address;
    uint64_t end_address;
    std::vector<Instruction> instructions;
    std::vector<uint64_t> successors; // Addresses of next blocks
};

enum class Arch {
    X86,
    X64,
    ARM,
    ARM64
};

class Disassembler {
public:
    Disassembler(Arch arch = Arch::X64);
    ~Disassembler();
    
    void set_arch(Arch arch);
    std::vector<Instruction> disassemble(const uint8_t* code, size_t code_size, uint64_t address);
    std::vector<BasicBlock> build_cfg(const std::vector<Instruction>& instructions);

private:
    csh handle;
    Arch current_arch;
    void init_capstone(Arch arch);
};