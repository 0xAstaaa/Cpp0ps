#pragma once
#include <map>
#include <string>
#include <vector>
#include <iostream>
#include "Disassembler.h"
#include "Loader.h"

struct RegisterState {
    uint64_t value = 0;
    bool is_known = false;
};

struct ComparisonEvent {
    uint64_t address;
    std::string reg;
    uint64_t value;
    std::string type; // "==" or "!=" etc
};

class Emulator {
public:
    Emulator(const Loader* loader);
    void reset();
    
    // Run emulation on a sequence of instructions
    void emulate(const std::vector<Instruction>& instructions);
    
    const std::vector<ComparisonEvent>& get_findings() const { return findings; }

private:
    const Loader* loader;
    std::map<std::string, RegisterState> registers;
    std::vector<ComparisonEvent> findings;
    
    // Memory map cache (simple)
    std::map<uint64_t, uint64_t> memory;

    uint64_t get_reg_value(const std::string& reg);
    void set_reg_value(const std::string& reg, uint64_t val);
    
    // Operand parsing helpers
    bool parse_operand(const std::string& op, uint64_t& out_val);
    std::string get_reg_name(const std::string& op);
    bool is_register(const std::string& op);
    bool is_memory_deref(const std::string& op, uint64_t& out_addr);
};
