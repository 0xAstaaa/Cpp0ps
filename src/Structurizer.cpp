#include "Structurizer.h"
#include <algorithm>
#include <sstream>

Structurizer::Structurizer(const std::vector<BasicBlock>& blocks) : blocks(blocks) {
    for(size_t i=0; i<blocks.size(); ++i) {
        addr_to_block_idx[blocks[i].start_address] = i;
    }
}

std::shared_ptr<BlockNode> Structurizer::analyze(uint64_t start_addr) {
    std::shared_ptr<BlockNode> root = std::make_shared<BlockNode>();
    if (blocks.empty()) return root;
    
    int start_idx = 0;
    if (start_addr != 0) {
        if (addr_to_block_idx.count(start_addr)) {
            start_idx = addr_to_block_idx[start_addr];
        } else {
            return root; // Address not found
        }
    }
    
    std::set<int> path;
    auto node = process_region(start_idx, path, -1, 0);
    if(node) root->add(node);
    
    return root;
}

std::string Structurizer::get_condition(const BasicBlock& bb) {
    if (bb.instructions.empty()) return "true";
    const auto& last = bb.instructions.back();
    if (last.mnemonic[0] == 'j' && last.mnemonic != "jmp") {
        return last.mnemonic + " " + last.op_str; 
    }
    return "unknown_cond";
}

std::shared_ptr<ASTNode> Structurizer::process_region(int block_idx, std::set<int> path, int stop_at_block_idx, int depth) {
    if (depth > 50) return std::make_shared<InstructionNode>("// Depth limit reached");
    if (block_idx < 0 || block_idx >= blocks.size()) return nullptr;
    if (block_idx == stop_at_block_idx) return nullptr;

    if (path.count(block_idx)) {
        return std::make_shared<InstructionNode>("continue; // Loop detected");
    }
    path.insert(block_idx);

    const BasicBlock& bb = blocks[block_idx];
    std::shared_ptr<BlockNode> current_sequence = std::make_shared<BlockNode>();

    for(size_t i=0; i<bb.instructions.size(); ++i) {
        const auto& instr = bb.instructions[i];
        bool is_last_jump = (i == bb.instructions.size() - 1) && instr.is_jump;
        
        if (is_last_jump && !bb.successors.empty()) {
             continue;
        }
        current_sequence->add(std::make_shared<InstructionNode>(instr.mnemonic + " " + instr.op_str + ";"));
    }

    if (bb.successors.empty()) {
        if (!bb.instructions.empty() && bb.instructions.back().mnemonic == "ret") {
             current_sequence->add(std::make_shared<InstructionNode>("return;"));
        }
        return current_sequence;
    }

    if (bb.successors.size() == 1) {
        int next_idx = -1;
        if(addr_to_block_idx.count(bb.successors[0])) next_idx = addr_to_block_idx[bb.successors[0]];
        
        if (next_idx != -1) {
            auto next_node = process_region(next_idx, path, stop_at_block_idx, depth + 1);
            if (next_node) current_sequence->add(next_node);
        } else {
             current_sequence->add(std::make_shared<InstructionNode>("// Unresolved jump to 0x" + std::to_string(bb.successors[0])));
        }
        return current_sequence;
    }

    if (bb.successors.size() == 2) {
        uint64_t target_addr = bb.successors[0];
        uint64_t fallthrough_addr = bb.successors[1];

        int target_idx = addr_to_block_idx.count(target_addr) ? addr_to_block_idx[target_addr] : -1;
        int fall_idx = addr_to_block_idx.count(fallthrough_addr) ? addr_to_block_idx[fallthrough_addr] : -1;

        bool is_loop = false;
        if (path.count(target_idx)) is_loop = true;

        if (is_loop) {
            auto loop = std::make_shared<LoopNode>("true");
            current_sequence->add(std::make_shared<InstructionNode>("// Loop back-edge detected to " + std::to_string(target_addr)));
            
            if (fall_idx != -1) {
                auto next_node = process_region(fall_idx, path, stop_at_block_idx, depth + 1);
                if(next_node) current_sequence->add(next_node);
            }
        } else {
            auto if_node = std::make_shared<IfElseNode>(get_condition(bb));
            
            if_node->then_block->add(std::make_shared<InstructionNode>("// Branch Target"));
            if (target_idx != -1) {
                auto t_node = process_region(target_idx, path, stop_at_block_idx, depth + 1); 
                if(t_node) if_node->then_block->add(t_node);
            }
            
            if_node->else_block->add(std::make_shared<InstructionNode>("// Branch Fallthrough"));
            if (fall_idx != -1) {
                auto f_node = process_region(fall_idx, path, stop_at_block_idx, depth + 1);
                if(f_node) if_node->else_block->add(f_node);
            }

            current_sequence->add(if_node);
        }
        return current_sequence;
    }
    
    return current_sequence;
}
