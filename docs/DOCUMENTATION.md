# CppOps Documentation

**CppOps** is a professional-grade C++ Binary Analysis Suite designed for reverse engineering, security assessment, and CTF challenges. It provides a comprehensive set of tools for static analysis, including disassembly, decompilation, control flow structuring, emulation, and more.

## Installation

### Prerequisites
*   **Linux** (Ubuntu/Debian recommended)
*   **g++** (C++17 compliant)
*   **Make**
*   **Git** (for fetching dependencies)
*   **Capstone Engine** (automatically fetched via CMake, or install `libcapstone-dev`)

### Build
```bash
make
# Or with CMake
mkdir build && cd build
cmake ..
make
```

## Usage

CppOps can be used in CLI mode for quick tasks or Interactive Mode for deep analysis.

### Interactive Mode (Recommended)
```bash
./CppOps <binary_path> --interactive
```

### CLI Mode
```bash
./CppOps <binary> [options]
```
*   `--info`: Display file header and security info.
*   `--disasm`: Disassemble the `.text` section.
*   `--decompile`: Decompile the binary to C++-like pseudocode.
*   `-o <file>`: Output result to file.

## Interactive Commands

Once in the shell (`CppOps>`), the following commands are available:

### Analysis & Info
*   **`info`**: Displays ELF header information (Entry point, Architecture) and Security mitigations (NX, PIE, Canary, RELRO).
*   **`sections`**: Lists all binary sections with size, entropy, and permissions.
*   **`deps`**: Lists shared library dependencies.
*   **`symbols`**: detailed list of symbols (functions, objects) with demangled names.
*   **`rtti`**: Scans for Run-Time Type Information (RTTI) to recover class names and inheritance hierarchies (MSVC/GCC).
*   **`strings [min_len]`**: Scans for ASCII strings (default min_len: 4).

### Disassembly & Decompilation
*   **`disasm <addr> <count>`**: Disassembles `count` instructions starting at `addr`.
*   **`decompile`**: Decompiles the entire `.text` section (output can be huge).
*   **`save <file.cpp>`**: Decompiles and saves the output to a file.
*   **`struct`**: (Experimental) Structured Decompilation. Attempts to recover `if/else` and `while` loops instead of `goto`.
*   **`cfg <addr> <count> <out.dot>`**: Generates a Control Flow Graph (DOT format) for the specified range. Visualization can be done with `xdot` or online viewers.

### Reverse Engineering Utilities
*   **`xref <addr>`**: Finds cross-references (calls, jumps, data refs) TO the specified address. Essential for finding who calls a function.
*   **`gadgets [max_instr]`**: Finds ROP (Return-Oriented Programming) gadgets. Default max instructions: 5.
*   **`scan <hex_bytes>`**: Scans memory for a byte pattern (e.g., `scan 55 48 89 E5`).
*   **`hex <addr> <size>`**: Hex dump of memory.

### Dynamic/Static Analysis
*   **`analyze <addr> <count>`**: Runs a **Static Emulator** on the code. It tracks register values and flags interesting behaviors like comparisons against constants (great for finding hidden passwords/keys).
*   **`write <addr> <hex_bytes>`**: Patches memory at `addr` with new bytes. Useful for bypassing checks (e.g., patching `jz` to `jnz`).
*   **`patch antidebug <outfile>`**: Automatically finds and NOPs out common anti-debugging calls (ptrace).

## Tutorial: Reversing 'Hard Target'

1.  **Load the binary**: `./CppOps tests/hard_target --interactive`
2.  **Find the password**:
    *   List symbols: `symbols` -> Note `check_password_vm`.
    *   Find address: `0x2329`.
    *   Analyze logic: `analyze 0x2329 200`
    *   **Result**: The emulator reveals comparisons with 'S', 'u', 'p', 'e', 'r'.
3.  **Bypass a check**:
    *   Disassemble checking function: `disasm <addr> 20`.
    *   Identify the jump instruction (e.g., `je 0x...`).
    *   Write NOPs (0x90) or patch the byte: `write <addr> 90 90`.
4.  **Visualize Control Flow**:
    *   Generate CFG: `cfg 0x2329 100 vm_flow.dot`.
    *   View: `xdot vm_flow.dot`.

## Architecture
CppOps is modular:
*   **Loader**: ELF parsing (via ELFIO).
*   **Disassembler**: Capstone Engine wrapper.
*   **Decompiler**: Lifting to AST (Abstract Syntax Tree).
*   **Structurizer**: Control flow recovery algorithms.
*   **Emulator**: Lightweight register tracking.
*   **Scanners**: Pattern, String, RTTI, XRef.

## Author
**0xAsta**
