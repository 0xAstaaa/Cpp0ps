#include "Utils.h"
#include <iostream>
#include <fstream>
#include <map>
#include <ctime>
#include <sys/stat.h>
#include <algorithm>

double Utils::calculate_entropy(const uint8_t* data, size_t size) {
    if (size == 0) return 0.0;

    std::map<uint8_t, size_t> frequencies;
    for (size_t i = 0; i < size; ++i) {
        frequencies[data[i]]++;
    }

    double entropy = 0.0;
    for (auto& pair : frequencies) {
        double p = (double)pair.second / size;
        entropy -= p * std::log2(p);
    }

    return entropy;
}

double Utils::calculate_entropy(const char* data, size_t size) {
    return calculate_entropy(reinterpret_cast<const uint8_t*>(data), size);
}

std::string Utils::hex_dump(const void* data, size_t size, size_t limit) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    std::stringstream ss;
    size_t display_size = (limit > 0 && limit < size) ? limit : size;

    for (size_t i = 0; i < display_size; i += 16) {
        // Address offset
        ss << format_address(i) << ": ";

        // Bytes (Hex)
        for (size_t j = 0; j < 16; ++j) {
            if (i + j < display_size) {
                ss << std::hex << std::setw(2) << std::setfill('0') << (int)p[i + j] << " ";
            } else {
                ss << "   ";
            }
        }

        ss << " |";

        // Bytes (ASCII)
        for (size_t j = 0; j < 16; ++j) {
            if (i + j < display_size) {
                unsigned char c = p[i + j];
                if (c >= 32 && c <= 126) {
                    ss << (char)c;
                } else {
                    ss << ".";
                }
            }
        }
        ss << "|" << std::endl;
    }

    if (limit > 0 && size > limit) {
        ss << "... (" << (size - limit) << " bytes truncated)" << std::endl;
    }

    return ss.str();
}

std::string Utils::format_address(uint64_t addr) {
    std::stringstream ss;
    ss << "0x" << std::hex << std::setw(8) << std::setfill('0') << addr;
    return ss.str();
}

std::string Utils::bytes_to_string(const std::vector<uint8_t>& bytes) {
    std::stringstream ss;
    for (auto b : bytes) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)b << " ";
    }
    return ss.str();
}

bool Utils::is_printable(const std::string& s) {
    for (char c : s) {
        if (c < 32 || c > 126) return false;
    }
    return true;
}

std::string Utils::sanitize_string(const std::string& s) {
    std::string clean;
    for (char c : s) {
        if (c >= 32 && c <= 126) clean += c;
        else clean += '.';
    }
    return clean;
}

std::vector<std::string> Utils::split(const std::string& s, char delimiter) {
    std::vector<std::string> tokens;
    std::string token;
    std::istringstream tokenStream(s);
    while (std::getline(tokenStream, token, delimiter)) {
        tokens.push_back(token);
    }
    return tokens;
}

bool Utils::file_exists(const std::string& path) {
    struct stat buffer;
    return (stat(path.c_str(), &buffer) == 0);
}

size_t Utils::file_size(const std::string& path) {
    struct stat buffer;
    if (stat(path.c_str(), &buffer) == 0) {
        return buffer.st_size;
    }
    return 0;
}

std::string Utils::timestamp_to_string(uint64_t timestamp) {
    std::time_t t = (std::time_t)timestamp;
    char buffer[100];
    if (std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", std::localtime(&t))) {
        return std::string(buffer);
    }
    return "Invalid Timestamp";
}
