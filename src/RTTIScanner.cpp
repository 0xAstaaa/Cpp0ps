#include "RTTIScanner.h"
#include "Demangler.h"
#include <iostream>
#include <map>

// Itanium C++ ABI structures (simplified)
// vtable: [offset_to_top, typeinfo_ptr, virtual_functions...]

RTTIScanner::RTTIScanner(Loader* loader) : loader(loader) {}

std::vector<ClassInfo> RTTIScanner::scan() {
    std::vector<ClassInfo> classes;
    auto symbols = loader->get_all_symbols();
    std::map<uint64_t, std::string> typeinfo_map;

    // First Pass: Find TypeInfos
    for (const auto& sym : symbols) {
        if (sym.name.find("_ZTI") == 0) {
            typeinfo_map[sym.address] = sym.name;
        }
    }

    // Second Pass: Find VTables and link to TypeInfo
    for (const auto& sym : symbols) {
        if (sym.name.find("_ZTV") == 0) {
            ClassInfo cls;
            cls.mangled_name = sym.name.substr(4); 
            
            // Standard demangling
            std::string demangled = Demangler::demangle(sym.name);
            if (demangled.find("vtable for ") == 0) {
                cls.demangled_name = demangled.substr(11);
            } else {
                cls.demangled_name = demangled;
            }
            
            cls.vtable_addr = sym.address;
            
            // Read VTable Data to find TypeInfo Pointer
            // VTable usually points to code, but at offset -8 (or similar) is the TypeInfo ptr.
            // In the symbol table, _ZTV points to the START of the vtable data block.
            // The actual vptr points to _ZTV + 16 (on 64-bit: offset_to_top + typeinfo).
            // So at _ZTV + 8 should be the typeinfo pointer.
            
            auto sec = loader->get_section(".data.rel.ro"); // Vtables often here
            if(!sec) sec = loader->get_section(".rodata");
            
            if (sec) {
                // Determine offset in section
                if (sym.address >= sec->vaddr && sym.address < sec->vaddr + sec->size) {
                    uint64_t offset = sym.address - sec->vaddr;
                    // Assume 64-bit layout
                    // +0: Offset to top (usually 0)
                    // +8: TypeInfo Pointer
                    // +16: First Virtual Function
                    
                    if (offset + 16 <= sec->size) {
                        // Read TypeInfo Ptr at offset + 8
                        const char* ptr_loc = sec->data + offset + 8;
                        uint64_t typeinfo_ptr = 0;
                        // Handle Endianness (assuming Little Endian for x86)
                        // This is a direct cast, works if host is same endian as target
                        typeinfo_ptr = *(const uint64_t*)ptr_loc;
                        
                        cls.typeinfo_addr = typeinfo_ptr;
                        
                        // Check if we found this typeinfo symbol
                        /*
                        if(typeinfo_map.count(typeinfo_ptr)) {
                             // Verified
                        }
                        */
                    }
                }
            }
            
            classes.push_back(cls);
        }
    }
    return classes;
}