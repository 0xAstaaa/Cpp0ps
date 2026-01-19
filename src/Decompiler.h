#pragma once
#include "Disassembler.h"
#include "Loader.h"
#include <string>
#include <vector>

class Decompiler {
public:
    Decompiler(Loader* loader = nullptr); // Optional loader for symbol resolution
    void decompile(const std::vector<Instruction>& instructions, std::ostream& out = std::cout);
    void decompile_structured(const std::vector<Instruction>& instructions, std::ostream& out = std::cout);
    std::string lift_instruction(const Instruction& instr);

private:
    Loader* loader;
};