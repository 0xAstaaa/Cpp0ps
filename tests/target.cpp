#include <iostream>
#include <string>
#include <vector>

// Abstract base class
class SecretBase {
public:
    virtual void reveal() = 0;
    virtual ~SecretBase() {}
};

class Flag : public SecretBase {
public:
    void reveal() override {
        std::cout << "H1332N_TEXT_T0_T2ST" << std::endl;
    }
};

class Decoy : public SecretBase {
public:
    void reveal() override {
        std::cout << "Try harder!" << std::endl;
    }
};

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: ./target <password>" << std::endl;
        return 1;
    }

    std::string password = argv[1];
    SecretBase* obj;

    if (password == "supersecret") {
        obj = new Flag();
    } else {
        obj = new Decoy();
    }

    obj->reveal();
    delete obj;
    return 0;
}
