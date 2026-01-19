# CppOps - Professional C++ Binary Analysis Suite

**CppOps** is a powerful, interactive command-line tool designed for the static and dynamic analysis of C++ ELF binaries. It combines traditional reverse engineering capabilities (disassembly, decompilation) with advanced C++-specific features (RTTI reconstruction, vtable analysis) and a custom emulation engine for automated analysis.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)
![Standard](https://img.shields.io/badge/C%2B%2B-17-blue.svg)

## Key Features

*   **Advanced Static Analysis**
    *   **RTTI Scanner**: Automatically reconstructs class hierarchies and detects polymorphic types (GCC/Clang/MSVC).
    *   **Security Check**: Detects binary protections (NX, PIE, Canary, RELRO).
    *   **Dependency Analyzer**: Lists shared libraries and symbol imports.

*   **Reverse Engineering**
    *   **Disassembler**: Powered by Capstone Engine (x86, x64, ARM, ARM64).
    *   **Decompiler**: Lifts assembly to C++-like pseudocode.
    *   **Structured Decompilation**: (Experimental) Recovers control flow structures (`if`, `while`, `loops`) from raw assembly.
    *   **CFG Generator**: Exports Control Flow Graphs to Graphviz (`.dot`) format.

*   **Automated Analysis**
    *   **Static Emulator**: Simulates code execution to track register values and identify hidden constants/keys without running the binary.
    *   **Gadget Finder**: Locates ROP (Return-Oriented Programming) gadgets for exploit development.
    *   **XRef Scanner**: Finds cross-references to functions and data.

*   **Patching & Manipulation**
    *   **Memory Patcher**: Write bytes directly to memory segments.
    *   **Anti-Debug Removal**: Automatically finds and NOPs out common anti-debugging techniques (`ptrace`).

## Installation

### Prerequisites
*   Linux (Ubuntu/Debian recommended)
*   `g++` (C++17 or later)
*   `make` or `cmake`
*   `git`
*   `libcapstone-dev` (Optional: The build system can fetch it if configured, but system package is recommended)

### Build
```bash
# Clone the repository
git clone https://github.com/yourusername/CppOps.git
cd CppOps

# Initialize dependencies
make deps

# Build
make
```

## Usage

CppOps runs best in **Interactive Mode**, providing a shell-like environment for deep analysis.

```bash
./CppOps <binary_path> --interactive
```

### Common Commands

| Command | Description |
| :--- | :--- |
| `info` | Show binary headers and security mitigations. |
| `analyze <addr> <cnt>` | Emulate instructions to find hidden values. |
| `struct` | Decompile the current section with structure recovery. |
| `cfg <addr> <cnt> <out>` | Generate a Control Flow Graph (DOT file). |
| `gadgets` | Find ROP gadgets. |
| `xref <addr>` | Show what calls or references an address. |
| `rtti` | Scan for Run-Time Type Information. |
| `patch antidebug <out>` | Remove anti-debugging checks. |

### Example Session

```text
$ ./CppOps target_binary --interactive
CppOps> info
Entry: 0x2240
Security: NX: Enabled | PIE: Enabled | Canary: Disabled

CppOps> analyze 0x2329 200
Emulation Analysis Report:
  0x23ea: byte ptr [rbp - 5] == 0x53 ('S')
  0x241c: al == 0x75 ('u')
  0x2451: al == 0x70 ('p')

CppOps> cfg 0x2329 100 flow.dot
CFG written to flow.dot
```

See [docs/DOCUMENTATION.md](docs/DOCUMENTATION.md) for a full command reference.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1.  Fork the project.
2.  Create your feature branch (`git checkout -b feature/AmazingFeature`).
3.  Commit your changes (`git commit -m 'Add some AmazingFeature'`).
4.  Push to the branch (`git push origin feature/AmazingFeature`).
5.  Open a Pull Request.

## 🤖 AI Contribution Note

This project was built with the assistance of AI for handling boilerplate tasks, initial configurations, and simple utility routines. However, the core architectural design, primary analysis logic (including the Decompiler, Structurizer, and Emulator), and overall system integration were directed and implemented by the owner.

## License

Distributed under the MIT License. See `LICENSE` for more information.

## Disclaimer

This tool is for **educational purposes and security research only**. The author is not responsible for any misuse of this software.