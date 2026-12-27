#pragma once
#include "platform.hpp"

namespace nl::win {
class TemporaryUser {
    HKEY key{};
    wstring name = LR"(Software\NestLink-Test-)" + random_name();

public:
    TemporaryUser() {
        check(RegCreateKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &key, nullptr) == ERROR_SUCCESS,
              "test registry");
        check(RegOverridePredefKey(HKEY_CURRENT_USER, key) == ERROR_SUCCESS, "test profile");
    }

    ~TemporaryUser() {
        RegOverridePredefKey(HKEY_CURRENT_USER, nullptr);
        RegCloseKey(key);
        RegDeleteTreeW(HKEY_CURRENT_USER, name.c_str());
    }
};
} // namespace nl::win
