
#pragma once
#include "platform.hpp"
#include <bitset>

namespace nl::win {
string sha256(string_view value);
void wipe_string(string& value);
string password_key(string_view password, const string& code, const string& salt);

struct AccessProof {
    string sid, code, salt, viewer, host, viewer_nonce, host_nonce, viewer_key, host_key;
};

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
// Both peers authenticate the same attempt, before opening any media path.
// These records use independent keys from live signaling and relay traffic.
string seal_proof(const Identity&, const AccessProof&, const string& key, bool host);
bool verify_proof(const Identity&, const AccessProof&, const string& key, bool host, const string& proof);
} // namespace nl::win
