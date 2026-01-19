#pragma once
#include <string>
#include <vector>
#include <memory>
#include <iostream>

enum class NodeType {
    BLOCK,
    INSTRUCTION,
    IF_ELSE,
    LOOP,
    FUNCTION
};

class ASTNode {
public:
    virtual ~ASTNode() = default;
    virtual void print(std::ostream& out, int indent = 0) const = 0;
    NodeType type;
    
protected:
    void print_indent(std::ostream& out, int indent) const {
        for(int i=0; i<indent; ++i) out << "    ";
    }
};

class InstructionNode : public ASTNode {
public:
    std::string text;
    InstructionNode(const std::string& t) : text(t) { type = NodeType::INSTRUCTION; }
    void print(std::ostream& out, int indent) const override {
        print_indent(out, indent);
        out << text << "\n";
    }
};

class BlockNode : public ASTNode {
public:
    std::vector<std::shared_ptr<ASTNode>> children;
    BlockNode() { type = NodeType::BLOCK; }
    void add(std::shared_ptr<ASTNode> node) { children.push_back(node); }
    void print(std::ostream& out, int indent) const override {
        for(const auto& c : children) c->print(out, indent);
    }
};

class IfElseNode : public ASTNode {
public:
    std::string condition;
    std::shared_ptr<BlockNode> then_block;
    std::shared_ptr<BlockNode> else_block;
    
    IfElseNode(const std::string& cond) : condition(cond) {
        type = NodeType::IF_ELSE;
        then_block = std::make_shared<BlockNode>();
        else_block = std::make_shared<BlockNode>();
    }
    
    void print(std::ostream& out, int indent) const override {
        print_indent(out, indent);
        out << "if (" << condition << ") {\n";
        then_block->print(out, indent + 1);
        if (else_block && !else_block->children.empty()) {
            print_indent(out, indent);
            out << "} else {\n";
            else_block->print(out, indent + 1);
        }
        print_indent(out, indent);
        out << "}\n";
    }
};

class LoopNode : public ASTNode {
public:
    std::string condition;
    std::shared_ptr<BlockNode> body;
    bool is_do_while;
    
    LoopNode(const std::string& cond, bool do_while=false) : condition(cond), is_do_while(do_while) {
        type = NodeType::LOOP;
        body = std::make_shared<BlockNode>();
    }
    
    void print(std::ostream& out, int indent) const override {
        print_indent(out, indent);
        if (is_do_while) {
            out << "do {\n";
            body->print(out, indent + 1);
            print_indent(out, indent);
            out << "} while (" << condition << ");\n";
        } else {
            out << "while (" << condition << ") {\n";
            body->print(out, indent + 1);
            print_indent(out, indent);
            out << "}\n";
        }
    }
};
