#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <functional>
#include <memory>
#include <unistd.h>
#include <sys/ptrace.h>

#define HIDDEN __attribute__((visibility("hidden")))

class HIDDEN SecureModule {
public:
    virtual bool verify(const std::string& input) = 0;
    virtual ~SecureModule() {}
};

class HIDDEN PinPad : public SecureModule {
    int secret_pin = 1337;
public:
    bool verify(const std::string& input) override {
        try {
            int pin = std::stoi(input);
            return (pin ^ 0xDEAD) == (secret_pin ^ 0xDEAD);
        } catch (...) {
            return false;
        }
    }
};

class HIDDEN Biometric : public SecureModule {
public:
    bool verify(const std::string& input) override {
        if (input.length() != 10) return false;
        int sum = 0;
        for(char c : input) sum += c;
        return sum == 1000;
    }
};

// Control Flow Flattening Simulation (VM-like dispatcher)
bool check_password_vm(const std::string& password) {
    int state = 0;
    int i = 0;
    char k = 0;
    
    while (state != 99) {
        switch(state) {
            case 0:
                if (password.length() != 5) state = 98;
                else state = 1;
                break;
            case 1:
                k = password[0];
                state = 2;
                break;
            case 2:
                if (k != 'S') state = 98;
                else state = 3;
                break;
            case 3:
                if (password[1] != 'u') state = 98;
                else state = 4;
                break;
            case 4:
                if (password[2] != 'p') state = 98;
                else state = 5;
                break;
             case 5:
                if (password[3] != 'e') state = 98;
                else state = 6;
                break;
            case 6:
                if (password[4] != 'r') state = 98;
                else state = 99; // Success
                break;
            case 98: // Fail
                return false;
        }
    }
    return true;
}

void anti_debug() {
    if (ptrace(PTRACE_TRACEME, 0, 1, 0) < 0) {
        std::cout << "Debugging detected! Exiting..." << std::endl;
        exit(1);
    }
}

int main(int argc, char** argv) {
    anti_debug();

    if (argc < 3) {
        std::cout << "Usage: ./hard_target <type> <secret>" << std::endl;
        return 1;
    }

    std::string type = argv[1];
    std::string secret = argv[2];

    std::unique_ptr<SecureModule> module;

    if (type == "pin") {
        module = std::make_unique<PinPad>();
    } else if (type == "bio") {
        module = std::make_unique<Biometric>();
    } else {
        // Hidden backdoor
        if (check_password_vm(type)) {
            std::cout << "Access Granted: Backdoor Activated." << std::endl;
            return 0;
        }
        std::cout << "Invalid type" << std::endl;
        return 1;
    }

    if (module->verify(secret)) {
        std::cout << "Access Granted." << std::endl;
    } else {
        std::cout << "Access Denied." << std::endl;
    }

    return 0;
}
