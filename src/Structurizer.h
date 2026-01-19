#pragma once
#include "Disassembler.h"
#include "AST.h"
#include <map>
#include <set>

class Structurizer {
public:
    Structurizer(const std::vector<BasicBlock>& blocks);
    std::shared_ptr<BlockNode> analyze(uint64_t start_addr = 0);

private:
    const std::vector<BasicBlock>& blocks;
    std::map<uint64_t, int> addr_to_block_idx;
    std::vector<int> visited;
    
    // Core analysis methods
    std::shared_ptr<ASTNode> process_region(int block_idx, std::set<int> current_path, int stop_at_block_idx = -1, int depth = 0);
    
    std::string get_condition(const BasicBlock& bb);
};
