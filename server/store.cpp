#include "store.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <cerrno>
#include <cstdio>
#include <memory>
#include <unistd.h>

namespace nl {
static string hex(const unsigned char* bytes, size_t n) {
    constexpr char alphabet[] = "0123456789abcdef";
    string s(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        s[2 * i] = alphabet[bytes[i] >> 4];
        s[2 * i + 1] = alphabet[bytes[i] & 15];
    }
    return s;
}

string random_hex(size_t n) {
    std::array<unsigned char, 32> raw{};
    if (n > raw.size() || RAND_bytes(raw.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error("Random generator unavailable");
    return hex(raw.data(), n);
}

string digest(string_view input) {
    unsigned char bytes[SHA256_DIGEST_LENGTH];
    if (!SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), bytes))
        throw std::runtime_error("Digest failed");
    return hex(bytes, sizeof(bytes));
}

string derive(string_view password, string_view salt) {
    unsigned char bytes[32];
    if (!EVP_PBE_scrypt(password.data(), password.size(),
                        reinterpret_cast<const unsigned char*>(salt.data()), salt.size(), 1 << 16, 8, 1,
                        72 * 1024 * 1024, bytes, sizeof(bytes)))
        throw std::runtime_error("scrypt failed");
    return hex(bytes, sizeof(bytes));
}

bool equal(string_view a, string_view b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

Store::Store(const string& path) {
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                        nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("Cannot open database");
    }
    sqlite3_busy_timeout(db, 3000);
    if (sqlite3_exec(db, R"sql(
        PRAGMA foreign_keys=ON;
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS accounts(
          user TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, admin INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS devices(
          id TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
          name TEXT NOT NULL, token TEXT NOT NULL UNIQUE, web INTEGER NOT NULL, expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS devices_by_user ON devices(user);
        CREATE TABLE IF NOT EXISTS networks(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
          name TEXT NOT NULL, UNIQUE(user,name));
        CREATE TABLE IF NOT EXISTS members(
          network INTEGER REFERENCES networks ON DELETE CASCADE,
          device TEXT REFERENCES devices ON DELETE CASCADE,
          slot INTEGER NOT NULL, PRIMARY KEY(network, device), UNIQUE(network,slot));
        CREATE TABLE IF NOT EXISTS routes(
          label TEXT PRIMARY KEY, device TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
          port INTEGER NOT NULL, id TEXT UNIQUE NOT NULL);
    )sql",
                     nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("Database setup failed");
    }
}

Store::~Store() {
    sqlite3_close(db);
}

Json Store::rows(const char* sql, std::initializer_list<string> args) {
    sqlite3_stmt* p{};
    if (sqlite3_prepare_v2(db, sql, -1, &p, nullptr) != SQLITE_OK)
        throw std::runtime_error("Database statement");
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> st(p, sqlite3_finalize);
    if (sqlite3_bind_parameter_count(p) != static_cast<int>(args.size()))
        throw std::logic_error("Parameter count");
    int i = 1;
    for (auto& arg : args) {
        if (sqlite3_bind_text(p, i++, arg.data(), static_cast<int>(arg.size()), SQLITE_TRANSIENT) !=
            SQLITE_OK)
            throw std::runtime_error("Database parameter");
    }
    Json result = Json::array();
    for (;;) {
        const int step = sqlite3_step(p);
        if (step == SQLITE_DONE)
            return result;
        if (step == SQLITE_CONSTRAINT)
            throw Rejected("conflict");
        if (step != SQLITE_ROW)
            throw std::runtime_error("Database write or read failed");
        auto& row = result.emplace_back(Json::object());
        for (int c = 0; c < sqlite3_column_count(p); ++c) {
            auto key = sqlite3_column_name(p, c);
            if (sqlite3_column_type(p, c) == SQLITE_INTEGER)
                row[key] = sqlite3_column_int64(p, c);
            else if (sqlite3_column_type(p, c) == SQLITE_TEXT)
                row[key] = string(reinterpret_cast<const char*>(sqlite3_column_text(p, c)),
                                  sqlite3_column_bytes(p, c));
            else
                row[key] = nullptr;
        }
    }
}

Json Store::one(const char* sql, std::initializer_list<string> args) {
    auto result = rows(sql, args);
    return result.empty() ? Json{} : std::move(result.front());
}

Account Store::account(const string& user) {
    auto a = one("SELECT user,salt,hash,admin FROM accounts WHERE user=?", {user});
    return {str(a, "user"), str(a, "salt"), str(a, "hash"), number(a, "admin") == 1};
}

void Store::add_user(const Account& a) {
    require(username(a.user));
    rows("INSERT INTO accounts VALUES (?,?,?,?)", {a.user, a.salt, a.hash, a.admin ? "1" : "0"});
}

void Store::change_password(const Account& a, const string& keep) {
    rows("BEGIN IMMEDIATE");
    try {
        rows("UPDATE accounts SET salt=?,hash=? WHERE user=?", {a.salt, a.hash, a.user});
        rows("DELETE FROM devices WHERE user=? AND id<>?", {a.user, keep});
        rows("COMMIT");
    } catch (...) {
        rows("ROLLBACK");
        throw;
    }
    // Remove the installer-created bootstrap file only after the new password
    // has been committed. Never infer a file to delete beside an arbitrary DB.
    const auto* file = sqlite3_db_filename(db, "main");
    if (a.user == "admin" && file && string_view(file) == "/var/lib/nestlink/nestlink.db" &&
        unlink("/var/lib/nestlink/initial-password") != 0 && errno != ENOENT)
        std::perror("NestLink could not remove the obsolete initial password file");
}

void Store::remove_expired() {
    rows("DELETE FROM devices WHERE expires<=?", {std::to_string(now())});
}

Json Store::login(const Account& a, const string& name, bool web) {
    require(display_name(name));
    remove_expired();
    const auto count =
        one("SELECT COUNT(*) AS n FROM devices WHERE user=? AND web=?", {a.user, web ? "1" : "0"});
    if (web && number(count, "n") >= 8) {
        rows("DELETE FROM devices WHERE id=(SELECT id FROM devices WHERE user=? AND web=1 ORDER BY expires "
             "LIMIT 1)",
             {a.user});
    } else
        require(number(count, "n") < static_cast<int>(max_devices), "device_limit");
    auto id = random_hex(), token = random_hex(32);
    rows("INSERT INTO devices VALUES(?,?,?,?,?,?)", {id, a.user, name, digest(token), web ? "1" : "0",
                                                     std::to_string(now() + (web ? 43200 : 30 * 86400))});
    return {{"token", token}, {"id", id}, {"user", a.user}, {"version", version}};
}

Device Store::authenticate(const string& token) {
    require(hex_id(token, 64), "unauthorized");
    auto d = one(R"(SELECT id,user,name,web,expires,admin FROM devices JOIN accounts USING(user)
        WHERE token=? AND expires>?)",
                 {digest(token), std::to_string(now())});
    require(!d.empty(), "unauthorized");
    Device result{str(d, "id"),          str(d, "user"),          str(d, "name"),
                  number(d, "web") == 1, number(d, "admin") == 1, d["expires"].get<int64_t>()};
    extend(result);
    return result;
}

void Store::extend(Device& d) {
    const auto t = now();
    if (!d.web && d.expires > t && d.expires < t + 29 * 86400) {
        d.expires = t + 30 * 86400;
        rows("UPDATE devices SET expires=? WHERE id=?", {std::to_string(d.expires), d.id});
    }
}

IP Store::address(int net, const string& device) {
    const auto id = std::to_string(net);
    auto slot = one("SELECT slot FROM members WHERE network=? AND device=?", {id, device});
    int n = number(slot, "slot");
    if (n < 2) {
        auto taken = rows("SELECT slot FROM members WHERE network=? ORDER BY slot", {id});
        n = 2;
        for (const auto& row : taken) {
            if (number(row, "slot") != n)
                break;
            ++n;
        }
        require(n <= 254, "network_full");
        rows("INSERT INTO members VALUES(?,?,?)", {id, device, std::to_string(n)});
    }
    return {100, static_cast<uint8_t>(96 + (net / 256) % 16), static_cast<uint8_t>(net % 256),
            static_cast<uint8_t>(n)};
}
} // namespace nl
