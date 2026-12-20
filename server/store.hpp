#pragma once
#include "protocol.hpp"
#include <sqlite3.h>
#include <ctime>
#include <stdexcept>
#include <vector>

namespace nl {
struct Rejected : std::runtime_error {
    using std::runtime_error::runtime_error;
};

inline void require(bool ok, const char* reason = "invalid") {
    if (!ok)
        throw Rejected(reason);
}

inline int64_t now() {
    return std::time(nullptr);
}

string random_hex(size_t bytes = 8);
string digest(string_view input);
string derive(string_view password, string_view salt);
bool equal(string_view a, string_view b);

struct Account {
    string user, salt, hash;
    bool admin{};
};

struct Device {
    string id, user, name;
    bool web{}, admin{};
    int64_t expires{};
    string public_key;
};

class Store {
    sqlite3* db{};

public:
    explicit Store(const string& path, bool initialize = false);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    Json rows(const char* sql, std::initializer_list<string> args = {});
    Json one(const char* sql, std::initializer_list<string> args = {});
    Account account(const string& user);
    void add_user(const Account& account);
    void change_password(const Account& updated, const string& keep);
    Json login(const Account& account, const string& name, bool web, const string& proof,
               const string& public_key);
    void logout(const string& id);
    Device authenticate(const string& token);
    void extend(Device& device);
    void remove_expired();
    IP address(int network, const string& device);
};
} // namespace nl
