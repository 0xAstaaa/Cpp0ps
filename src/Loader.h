#pragma once
#include <string>
#include <vector>
#include <map>
#include <cstdint>
#include <elfio/elfio.hpp>

struct BinarySection {
    std::string name;
    uint64_t vaddr;
    uint64_t size;
    const char* data;
    double entropy;
    std::string type;
};

struct Symbol {
    std::string name;
    uint64_t address;
    uint64_t size;
    std::string type; // FUNC, OBJECT, etc.
};

struct SecurityInfo {
    bool has_nx;
    bool has_canary;
    bool has_pie;
    bool has_relro;
    bool has_rpath;
    std::string summary;
};

class Loader {
public:
    Loader(const std::string& filename);
    bool load();
    
    // Getters
    uint64_t get_entry_point();
    std::vector<BinarySection> get_sections();
    const BinarySection* get_section(const std::string& name);
    const ELFIO::elfio& get_elf() const { return reader; }
    std::string get_filename() const { return filename; }
    
    // Symbol Management
    std::string get_symbol_name(uint64_t address);
    std::vector<Symbol> get_all_symbols();
    
    // Advanced Analysis
    SecurityInfo check_security();
    std::vector<std::string> get_dependencies();
    std::string get_file_header_info();
    
    // Utilities
    bool is_dynamic() const;
    uint64_t get_image_base() const;

private:
    std::string filename;
    ELFIO::elfio reader;
    std::map<uint64_t, std::string> symbol_map;
    
    void parse_symbols();
    void analyze_sections();
    
    // Caching
    std::vector<BinarySection> cached_sections;
};
