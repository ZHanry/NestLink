
#pragma once
#include "platform.hpp"
#include <bitset>

namespace nl::win {
string sha256(string_view value);

// A private CNG P-256 blob is kept in the current user's DPAPI-protected device record.
// Only the SEC1 uncompressed public point is exchanged.
struct Identity {
    string secret, public_key;
    static Identity create();
    static Identity restore(const string& encoded);
};

// One instance per peer pair and session. Frames, input, transfers, ICE signalling and
// virtual packets share the same authenticated envelope, regardless of transport.
class Cipher {
    std::mutex mutex;
    BCRYPT_KEY_HANDLE tx{}, rx{};
    uint64_t outgoing{}, highest{};
    std::bitset<2048> received;

public:
    Cipher(const Identity& local, const string& remote, const string& context, const string& me,
           const string& peer);
    Cipher(const Cipher&) = delete;
    Cipher& operator=(const Cipher&) = delete;
    ~Cipher();
    string seal(string_view plain);
    std::optional<string> open(string_view envelope);
};
} // namespace nl::win
