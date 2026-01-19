#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <cmath>
#include <iomanip>
#include <sstream>
#include <filesystem>

namespace fs = std::filesystem;

// ANSI Colors
#define RESET   "\033[0m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define BLUE    "\033[34m"
#define MAGENTA "\033[35m"
#define CYAN    "\033[36m"
#define BOLD    "\033[1m"

class Utils {
public:
    // Math & Analysis
    static double calculate_entropy(const uint8_t* data, size_t size);
    static double calculate_entropy(const char* data, size_t size);
    
    // Formatting
    static std::string hex_dump(const void* data, size_t size, size_t limit = 0);
    static std::string format_address(uint64_t addr);
    static std::string bytes_to_string(const std::vector<uint8_t>& bytes);

    // String Utilities
    static bool is_printable(const std::string& s);
    static std::string sanitize_string(const std::string& s);
    static std::vector<std::string> split(const std::string& s, char delimiter);

    // File/Path
    static bool file_exists(const std::string& path);
    static size_t file_size(const std::string& path);

    // Time/Date (for timestamps in headers)
    static std::string timestamp_to_string(uint64_t timestamp);
};
