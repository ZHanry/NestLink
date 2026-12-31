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

Store::Store(const string& path, bool initialize) {
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX;
    if (initialize)
        flags |= SQLITE_OPEN_CREATE;
    if (sqlite3_open_v2(path.c_str(), &db, flags, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("Cannot open database");
    }
    try {
        sqlite3_busy_timeout(db, 3000);
        // Validate ownership and format before any persistent change, including enabling WAL.
        auto app = number(one("PRAGMA application_id"), "application_id");
        auto format = number(one("PRAGMA user_version"), "user_version");
        if (initialize) {
            if (app != 0 || format != 0 || !one("SELECT 1 FROM sqlite_schema LIMIT 1").empty())
                throw std::runtime_error("Initialization requires an empty database");
        } else if (app != 0x4e4c4e4b || format != 7) {
            throw std::runtime_error("Unrecognized NestLink database. Use a fresh installation.");
        }
        rows("PRAGMA foreign_keys=ON");
        rows("PRAGMA journal_mode=WAL");
        if (initialize && sqlite3_exec(db, R"sql(
        BEGIN IMMEDIATE;
        CREATE TABLE accounts(
          user TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, admin INTEGER NOT NULL);
        CREATE TABLE devices(
          id TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
          name TEXT NOT NULL, token TEXT UNIQUE, expires INTEGER NOT NULL,
          proof TEXT, public_key TEXT NOT NULL, web INTEGER GENERATED ALWAYS AS (proof IS NULL),
          UNIQUE(user,proof), CHECK(length(public_key)=130));
        CREATE TABLE networks(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
          name TEXT NOT NULL, UNIQUE(user,name));
        CREATE TABLE members(
          network INTEGER REFERENCES networks ON DELETE CASCADE,
          device TEXT REFERENCES devices ON DELETE CASCADE,
          slot INTEGER NOT NULL, PRIMARY KEY(network, device), UNIQUE(network,slot));
        CREATE TABLE services(
          id TEXT PRIMARY KEY, network INTEGER NOT NULL, device TEXT NOT NULL,
          guest TEXT NOT NULL REFERENCES accounts(user) ON DELETE CASCADE,
          protocol TEXT NOT NULL, port INTEGER NOT NULL,
          FOREIGN KEY(network,device) REFERENCES members(network,device) ON DELETE CASCADE,
          UNIQUE(network,device,guest,protocol,port));
        CREATE INDEX services_by_guest ON services(guest,network);
        CREATE TRIGGER revoke_last_service AFTER DELETE ON services
          WHEN NOT EXISTS(SELECT 1 FROM services WHERE guest=old.guest AND network=old.network)
          BEGIN
            DELETE FROM members WHERE network=old.network AND device IN
              (SELECT id FROM devices WHERE user=old.guest);
          END;
        CREATE TABLE access_log(
          sid TEXT PRIMARY KEY, host_user TEXT NOT NULL, viewer_user TEXT NOT NULL,
          host TEXT NOT NULL, viewer TEXT NOT NULL, host_name TEXT NOT NULL, viewer_name TEXT NOT NULL,
          web INTEGER NOT NULL, temporary INTEGER NOT NULL, files_only INTEGER NOT NULL DEFAULT 0,
          requested INTEGER NOT NULL, accepted INTEGER,
          ended INTEGER, control INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT 'pending');
        CREATE INDEX access_host ON access_log(host_user,requested DESC);
        CREATE INDEX access_viewer ON access_log(viewer_user,requested DESC);
        CREATE TABLE routes(
          id TEXT PRIMARY KEY, label TEXT NOT NULL UNIQUE, device TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
          port INTEGER NOT NULL, protocol TEXT NOT NULL CHECK(protocol IN ('https','tcp','udp')),
          source TEXT NOT NULL CHECK(protocol != 'https' OR source=''),
          revision TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0);
        PRAGMA application_id=0x4e4c4e4b;
        PRAGMA user_version=7;
        COMMIT;
    )sql",
                                       nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("Database setup failed");
        // An absent row means disabled. Keep existing accounts, device grants
        // and access history intact on databases of the supported format.
        rows("CREATE TABLE IF NOT EXISTS relay_policy(id INTEGER PRIMARY KEY CHECK(id=1),"
             "enabled INTEGER NOT NULL CHECK(enabled IN(0,1)))");
        // A station is an installation on this server, independent of account
        // membership. Its public number is permanent. No password lives here.
        rows("CREATE TABLE IF NOT EXISTS stations("
             "code TEXT PRIMARY KEY CHECK(length(code)=9 AND code NOT GLOB '*[^0-9]*'),"
             "secret TEXT UNIQUE NOT NULL, created INTEGER NOT NULL)");
        // 兼容已部署的 v7 数据库。旧版仍能读取原表，移除设备会同时清除备注。
        rows("CREATE TABLE IF NOT EXISTS device_notes("
             "device TEXT PRIMARY KEY NOT NULL REFERENCES devices(id) ON DELETE CASCADE,"
             "note TEXT NOT NULL CHECK(length(note) BETWEEN 1 AND 32))");
    } catch (...) {
        sqlite3_close(db);
        throw;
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
        // Password rotation retires sessions, including currently connected desktops.
        // Removing an enrolled device and its shares is a separate, explicit operation.
        for (const auto& row : rows("SELECT id FROM devices WHERE user=? AND id<>?", {a.user, keep}))
            logout(str(row, "id"));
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
    rows("DELETE FROM access_log WHERE requested<? AND ended IS NOT NULL",
         {std::to_string(now() - 180 * 86400)});
    rows("DELETE FROM devices WHERE web=1 AND expires<=?", {std::to_string(now())});
}

void Store::logout(const string& id) {
    // Retire credentials without discarding the device's virtual address or paused shares.
    rows("DELETE FROM devices WHERE id=? AND web=1", {id});
    rows("UPDATE devices SET token=NULL,expires=0 WHERE id=? AND web=0", {id});
}

Json Store::login(const Account& a, const string& name, bool web, const string& proof,
                  const string& public_key) {
    require(display_name(name));
    require((web ? proof.empty() : hex_id(proof, 64)) && hex_id(public_key, 130) &&
                public_key.starts_with("04"),
            "identity");
    remove_expired();
    auto token = random_hex(32);
    auto expiry = std::to_string(now() + (web ? 43200 : 30 * 86400));
    auto fingerprint = web ? string{} : digest(proof);
    if (!web) {
        auto identity =
            one("SELECT id,public_key FROM devices WHERE user=? AND proof=?", {a.user, fingerprint});
        if (!identity.empty()) {
            require(equal(str(identity, "public_key"), public_key), "identity");
            auto id = str(identity, "id");
            rows("UPDATE devices SET name=?,token=?,expires=? WHERE id=?",
                 {name, digest(token), expiry, id});
            return {{"token", token}, {"id", id}, {"user", a.user}, {"version", version}, {"reused", true}};
        }
    }
    const auto count =
        one("SELECT COUNT(*) AS n FROM devices WHERE user=? AND web=?", {a.user, web ? "1" : "0"});
    if (web && number(count, "n") >= 8) {
        rows("DELETE FROM devices WHERE id=(SELECT id FROM devices WHERE user=? AND web=1 ORDER BY expires "
             "LIMIT 1)",
             {a.user});
    } else
        require(number(count, "n") < static_cast<int>(max_devices), "device_limit");
    auto id = random_hex();
    rows("INSERT INTO devices(id,user,name,token,expires,proof,public_key) "
         "VALUES(?,?,?,?,?,NULLIF(?,''),NULLIF(?,''))",
         {id, a.user, name, digest(token), expiry, fingerprint, public_key});
    return {{"token", token}, {"id", id}, {"user", a.user}, {"version", version}};
}

Device Store::authenticate(const string& token) {
    require(hex_id(token, 64), "unauthorized");
    auto d = one(
        R"(SELECT id,devices.user,name,web,expires,admin,public_key FROM devices JOIN accounts USING(user)
        WHERE token=? AND expires>?)",
        {digest(token), std::to_string(now())});
    require(!d.empty(), "unauthorized");
    Device result{str(d, "id"),          str(d, "user"),          str(d, "name"),
                  number(d, "web") == 1, number(d, "admin") == 1, d["expires"].get<int64_t>(),
                  str(d, "public_key")};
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
        require(taken.size() < max_devices, "network_full");
        n = 2;
        for (const auto& row : taken) {
            if (number(row, "slot") != n)
                break;
            ++n;
        }
        require(n <= 254, "network_full");
        rows("INSERT INTO members VALUES(?,?,?)", {id, device, std::to_string(n)});
    }
    return network_address(net, n);
}
} // namespace nl
