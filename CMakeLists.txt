cmake_minimum_required(VERSION 3.14)
project(CppOps)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

# ELFIO for ELF parsing
FetchContent_Declare(
  elfio
  GIT_REPOSITORY https://github.com/serge1/ELFIO.git
  GIT_TAG        d251da09a07d8382084f9202a88439d5b736b998 # Recent commit
)
FetchContent_MakeAvailable(elfio)

# Capstone for disassembly
FetchContent_Declare(
  capstone
  GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
  GIT_TAG        5.0.1
)
set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "Do not build cstool" FORCE)
set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "Do not build tests" FORCE)
FetchContent_MakeAvailable(capstone)

include_directories(${elfio_SOURCE_DIR})

add_executable(CppOps
  src/main.cpp
  src/Loader.cpp
  src/Demangler.cpp
  src/Disassembler.cpp
  src/Decompiler.cpp
  src/RTTIScanner.cpp
  src/StringScanner.cpp
  src/Utils.cpp
  src/PatternScanner.cpp
  src/GadgetFinder.cpp
  src/XRefScanner.cpp
  src/Patcher.cpp
  src/Structurizer.cpp
)

target_link_libraries(CppOps PRIVATE capstone)
