#include "Loader.h"
#include "Utils.h"
#include <iostream>
#include <sstream>

Loader::Loader(const std::string& filename) : filename(filename) {}

bool Loader::load() {
    if (!reader.load(filename)) {
        std::cerr << "Failed to load ELF file: " << filename << std::endl;
        return false;
    }
    
    // Validate basic ELF
    if (reader.get_class() == ELFIO::ELFCLASSNONE) {
        std::cerr << "Invalid ELF class" << std::endl;
        return false;
    }

    parse_symbols();
    analyze_sections();
    return true;
}

uint64_t Loader::get_entry_point() {
    return reader.get_entry();
}

std::vector<BinarySection> Loader::get_sections() {
    return cached_sections;
}

const BinarySection* Loader::get_section(const std::string& name) {
    for (const auto& section : cached_sections) {
        if (section.name == name) {
            // Return address of the element in the vector. 
            // Note: Vector reallocation invalidates pointers, but since we cache once at load(), it's safe if not modified.
            // However, to be perfectly safe, we'll re-scan the vector index.
            // Actually, we can just return a pointer to the element in the cached vector.
            // But to avoid the static buffer hack from before, we use the member cache.
             for(size_t i=0; i<cached_sections.size(); ++i) {
                 if(cached_sections[i].name == name) return &cached_sections[i];
             }
        }
    }
    return nullptr;
}

void Loader::analyze_sections() {
    cached_sections.clear();
    for (const auto& section : reader.sections) {
        BinarySection sec;
        sec.name = section->get_name();
        sec.vaddr = section->get_address();
        sec.size = section->get_size();
        sec.data = section->get_data();
        
        // Calculate Entropy to detect packing
        if (sec.data) {
            sec.entropy = Utils::calculate_entropy(sec.data, sec.size);
        } else {
            sec.entropy = 0.0;
        }
        
        // Type classification
        if (section->get_type() == ELFIO::SHT_PROGBITS) sec.type = "CODE/DATA";
        else if (section->get_type() == ELFIO::SHT_NOBITS) sec.type = "BSS";
        else if (section->get_type() == ELFIO::SHT_DYNAMIC) sec.type = "DYNAMIC";
        else if (section->get_type() == ELFIO::SHT_STRTAB) sec.type = "STRTAB";
        else if (section->get_type() == ELFIO::SHT_SYMTAB) sec.type = "SYMTAB";
        else sec.type = "OTHER";

        cached_sections.push_back(sec);
    }
}

void Loader::parse_symbols() {
    auto process_section = [&](ELFIO::section* sec) {
        if (!sec) return;
        ELFIO::symbol_section_accessor symbols(reader, sec);
        for (unsigned int i = 0; i < symbols.get_symbols_num(); ++i) {
            std::string name;
            ELFIO::Elf64_Addr value;
            ELFIO::Elf_Xword size;
            unsigned char bind;
            unsigned char type;
            unsigned char other;
            ELFIO::Elf_Half shndx;
            
            if (symbols.get_symbol(i, name, value, size, bind, type, shndx, other)) {
                if (!name.empty() && value != 0) {
                    symbol_map[value] = name;
                }
            }
        }
    };

    process_section(reader.sections[".symtab"]);
    process_section(reader.sections[".dynsym"]);
}

std::string Loader::get_symbol_name(uint64_t address) {
    if (symbol_map.find(address) != symbol_map.end()) {
        return symbol_map[address];
    }
    return "";
}

std::vector<Symbol> Loader::get_all_symbols() {
    std::vector<Symbol> result;
    auto extract = [&](ELFIO::section* sec, const std::string& sec_name) {
         if (!sec) return;
        ELFIO::symbol_section_accessor symbols(reader, sec);
        for (unsigned int i = 0; i < symbols.get_symbols_num(); ++i) {
            std::string name;
            ELFIO::Elf64_Addr value;
            ELFIO::Elf_Xword size;
            unsigned char bind;
            unsigned char type;
            unsigned char other;
            ELFIO::Elf_Half shndx;
            
            symbols.get_symbol(i, name, value, size, bind, type, shndx, other);
            if(!name.empty()) {
                std::string type_str = "UNK";
                if(type == ELFIO::STT_FUNC) type_str = "FUNC";
                if(type == ELFIO::STT_OBJECT) type_str = "OBJ";
                result.push_back({name, value, size, type_str});
            }
        }
    };
    
    extract(reader.sections[".symtab"], ".symtab");
    extract(reader.sections[".dynsym"], ".dynsym");
    return result;
}

SecurityInfo Loader::check_security() {
    SecurityInfo info = {false, false, false, false, false, ""};
    
    // NX (No-Execute) - Stack is not executable
    // Checked via Program Headers (PT_GNU_STACK)
    for (const auto& segment : reader.segments) {
        if (segment->get_type() == ELFIO::PT_GNU_STACK) {
            if ((segment->get_flags() & ELFIO::PF_X) == 0) {
                info.has_nx = true;
            }
        }
    }

    // PIE (Position Independent Executable)
    if (reader.get_type() == ELFIO::ET_DYN) {
        info.has_pie = true;
    }

    // Canary (Stack Protector)
    // Check all symbols (including imports which have addr 0)
    auto all_syms = get_all_symbols();
    for(const auto& sym : all_syms) {
        if (sym.name.find("__stack_chk_fail") != std::string::npos) {
            info.has_canary = true;
            break;
        }
    }

    // RELRO (Relocation Read-Only)
    for (const auto& segment : reader.segments) {
        if (segment->get_type() == ELFIO::PT_GNU_RELRO) {
            info.has_relro = true;
            break;
        }
    }
    
    // RPATH (Run path)
    auto dyn_sec = reader.sections[".dynamic"];
    if (dyn_sec) {
        ELFIO::dynamic_section_accessor dynamic(reader, dyn_sec);
        for (int i = 0; i < dynamic.get_entries_num(); ++i) {
            ELFIO::Elf_Xword tag;
            ELFIO::Elf_Xword value;
            std::string str;
            dynamic.get_entry(i, tag, value, str);
            if (tag == ELFIO::DT_RPATH || tag == ELFIO::DT_RUNPATH) {
                info.has_rpath = true;
            }
        }
    }

    std::stringstream ss;
    ss << "NX: " << (info.has_nx ? "Enabled" : "Disabled") << " | ";
    ss << "PIE: " << (info.has_pie ? "Enabled" : "Disabled") << " | ";
    ss << "Canary: " << (info.has_canary ? "Enabled" : "Disabled") << " | ";
    ss << "RELRO: " << (info.has_relro ? "Enabled" : "Disabled") << " | ";
    ss << "RPATH: " << (info.has_rpath ? "Found" : "Clean");
    info.summary = ss.str();
    
    return info;
}

std::vector<std::string> Loader::get_dependencies() {
    std::vector<std::string> deps;
    auto dyn_sec = reader.sections[".dynamic"];
    if (dyn_sec) {
        ELFIO::dynamic_section_accessor dynamic(reader, dyn_sec);
        for (int i = 0; i < dynamic.get_entries_num(); ++i) {
            ELFIO::Elf_Xword tag;
            ELFIO::Elf_Xword value;
            std::string str;
            dynamic.get_entry(i, tag, value, str);
            if (tag == ELFIO::DT_NEEDED) {
                deps.push_back(str);
            }
        }
    }
    return deps;
}

std::string Loader::get_file_header_info() {
    std::stringstream ss;
    ss << "Class: " << (reader.get_class() == ELFIO::ELFCLASS64 ? "ELF64" : "ELF32") << std::endl;
    ss << "Encoding: " << (reader.get_encoding() == ELFIO::ELFDATA2LSB ? "Little Endian" : "Big Endian") << std::endl;
    ss << "OS ABI: " << (int)reader.get_os_abi() << std::endl;
    ss << "Machine: " << reader.get_machine() << std::endl;
    ss << "Entry: 0x" << std::hex << reader.get_entry();
    return ss.str();
}

bool Loader::is_dynamic() const {
    return reader.sections[".dynamic"] != nullptr;
}

uint64_t Loader::get_image_base() const {
    // For PIE, usually 0. For Exec, usually 0x400000.
    // Can infer from first loadable segment.
    for(const auto& segment : reader.segments) {
        if(segment->get_type() == ELFIO::PT_LOAD) {
            return segment->get_virtual_address();
        }
    }
    return 0;
}
