CXX = g++
CXXFLAGS = -std=c++17 -Iinclude -Ideps/ELFIO
LDFLAGS = -lcapstone

SRC = src/main.cpp src/Loader.cpp src/Demangler.cpp src/Disassembler.cpp src/Decompiler.cpp src/RTTIScanner.cpp src/StringScanner.cpp src/Utils.cpp src/PatternScanner.cpp src/GadgetFinder.cpp src/XRefScanner.cpp src/Patcher.cpp src/Structurizer.cpp src/Emulator.cpp
OBJ = $(SRC:.cpp=.o)
TARGET = CppOps

all: deps $(TARGET)

deps:
	if [ ! -d "deps/ELFIO" ]; then \
		git clone https://github.com/serge1/ELFIO.git deps/ELFIO; \
	fi

$(TARGET): $(OBJ)
	$(CXX) -o $@ $^ $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f src/*.o $(TARGET) tests/target