
#include "secure.hpp"

namespace nl::win {
namespace {
PUCHAR bytes(string_view s) {
    return reinterpret_cast<PUCHAR>(const_cast<char*>(s.data()));
}

string hex(string_view raw) {
    constexpr char table[] = "0123456789abcdef";
    string out;
    out.reserve(raw.size() * 2);
    for (unsigned char c : raw) {
        out.push_back(table[c >> 4]);
        out.push_back(table[c & 15]);
    }
    return out;
}

string unhex(string_view text) {
    check(text.size() % 2 == 0 && hex_id(text, text.size()), "identity");
    auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    string out(text.size() / 2, 0);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<char>((nibble(text[i * 2]) << 4) | nibble(text[i * 2 + 1]));
    return out;
}

struct Key {
    BCRYPT_KEY_HANDLE value{};

    ~Key() {
        if (value)
            BCryptDestroyKey(value);
    }
};

struct Secret {
    BCRYPT_SECRET_HANDLE value{};

    ~Secret() {
        if (value)
            BCryptDestroySecret(value);
    }
};

struct Buffer {
    string value;

    ~Buffer() { SecureZeroMemory(value.data(), value.size()); }
};

void import(Key& key, string_view data, bool private_key) {
    check(BCryptImportKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, nullptr,
                              private_key ? BCRYPT_ECCPRIVATE_BLOB : BCRYPT_ECCPUBLIC_BLOB, &key.value,
                              bytes(data), static_cast<ULONG>(data.size()), 0) == 0,
          "identity");
}

string mac(string_view key, string_view input) {
    string out(32, 0);
    check(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, bytes(key), static_cast<ULONG>(key.size()),
                     bytes(input), static_cast<ULONG>(input.size()), bytes(out), 32) == 0,
          "crypto");
    return out;
}

void derive(BCRYPT_KEY_HANDLE& key, string_view prk, const string& from, const string& to) {
    // RFC 5869 Expand, one 32-byte output block. The direction is part of info.
    Buffer material{mac(prk, "NestLink/1/" + from + "/" + to + "\x01")};
    check(BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &key, nullptr, 0, bytes(material.value), 32,
                                     0) == 0,
          "crypto");
}

bool transform(BCRYPT_KEY_HANDLE key, bool sending, string_view src, char* dest, string_view sequence,
               PUCHAR tag) {
    unsigned char nonce[12]{};
    memcpy(nonce + 4, sequence.data(), 8);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = nonce;
    auth.cbNonce = sizeof(nonce);
    auth.pbTag = tag;
    auth.cbTag = 16;
    ULONG count{};
    auto fn = sending ? BCryptEncrypt : BCryptDecrypt;
    auto n = static_cast<ULONG>(src.size());
    return fn(key, bytes(src), n, &auth, nullptr, 0, reinterpret_cast<PUCHAR>(dest), n, &count, 0) == 0 &&
           count == n;
}
} // namespace

void wipe_string(string& value) {
    if (!value.empty())
        SecureZeroMemory(value.data(), value.size());
    value.clear();
}

string password_key(string_view password, const string& code, const string& salt) {
    check(assistance_code(code) && hex_id(salt, 32) && !password.empty() && password.size() <= 32, "identity");
    const auto context = "NestLink/assist/1/" + code + "/" + salt;
    Buffer key{string(32, 0)};
    check(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA256_ALG_HANDLE, bytes(password),
                                static_cast<ULONG>(password.size()), bytes(context),
                                static_cast<ULONG>(context.size()), 600000, bytes(key.value), 32, 0) == 0,
          "crypto");
    return hex(key.value);
}

namespace {
string password_tag(const AccessProof& e, const string& key, bool by_host) {
    check(hex_id(key, 64) && hex_id(e.sid) && assistance_code(e.code) && hex_id(e.salt, 32) &&
              hex_id(e.viewer) && hex_id(e.host) && hex_id(e.viewer_nonce, 32) && hex_id(e.host_nonce, 32) &&
              hex_id(e.viewer_key, 130) && hex_id(e.host_key, 130), "identity");
    string text = by_host ? "host\n" : "viewer\n";
    text += "NestLink/assist/1";
    for (const auto* part : {&e.sid, &e.code, &e.salt, &e.viewer, &e.host, &e.viewer_nonce, &e.host_nonce,
                             &e.viewer_key, &e.host_key}) {
        text += '\n';
        text += *part;
    }
    Buffer secret{unhex(key)};
    return mac(secret.value, text);
}

Cipher proof_cipher(const Identity& local, const AccessProof& e, bool host) {
    const auto context = "assist/proof/" + e.sid + "/" + e.viewer_nonce + "/" + e.host_nonce;
    return Cipher(local, host ? e.viewer_key : e.host_key, context, host ? e.host : e.viewer,
                  host ? e.viewer : e.host);
}
} // namespace

string seal_proof(const Identity& local, const AccessProof& e, const string& key, bool host) {
    Buffer tag{password_tag(e, key, host)};
    return hex(proof_cipher(local, e, host).seal(tag.value));
}

bool verify_proof(const Identity& local, const AccessProof& e, const string& key, bool host, const string& proof) {
    if (!hex_id(proof, assist_proof_size))
        return false;
    auto opened = proof_cipher(local, e, host).open(unhex(proof));
    if (!opened || opened->size() != 32)
        return false;
    Buffer tag{password_tag(e, key, !host)};
    unsigned diff = 0;
    for (size_t i = 0; i < 32; ++i)
        diff |= static_cast<unsigned char>((*opened)[i] ^ tag.value[i]);
    wipe_string(*opened);
    return !diff;
}

string sha256(string_view value) {
    string out(32, 0);
    check(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes(value), static_cast<ULONG>(value.size()),
                     bytes(out), 32) == 0,
          "crypto");
    return hex(out);
}

Identity Identity::create() {
    Key key;
    check(BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, &key.value, 256, 0) == 0 &&
              BCryptFinalizeKeyPair(key.value, 0) == 0,
          "identity");
    Buffer raw{string(sizeof(BCRYPT_ECCKEY_BLOB) + 96, 0)};
    ULONG written{};
    check(BCryptExportKey(key.value, nullptr, BCRYPT_ECCPRIVATE_BLOB, bytes(raw.value),
                          static_cast<ULONG>(raw.value.size()), &written, 0) == 0 &&
              written == raw.value.size(),
          "identity");
    return restore(hex(raw.value));
}

Identity Identity::restore(const string& encoded) {
    check(hex_id(encoded, 2 * (sizeof(BCRYPT_ECCKEY_BLOB) + 96)), "identity");
    Buffer raw{unhex(encoded)};
    Key key;
    import(key, raw.value, true);
    return {encoded, "04" + hex(string_view(raw.value).substr(sizeof(BCRYPT_ECCKEY_BLOB), 64))};
}

Cipher::Cipher(const Identity& local, const string& remote, const string& context, const string& me,
               const string& peer) {
    check(hex_id(me) && hex_id(peer) && me != peer && !context.empty() && hex_id(remote, 130) &&
              remote.starts_with("04") && remote != local.public_key,
          "identity");
    Buffer blob{unhex(local.secret)};
    Key mine, theirs;
    import(mine, blob.value, true);
    BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDH_PUBLIC_P256_MAGIC, 32};
    auto other = string(reinterpret_cast<const char*>(&header), sizeof(header)) +
                 unhex(string_view(remote).substr(2));
    import(theirs, other, false);
    Secret secret;
    check(BCryptSecretAgreement(mine.value, theirs.value, &secret.value, 0) == 0, "crypto");
    Buffer shared{string(32, 0)};
    ULONG count{};
    check(BCryptDeriveKey(secret.value, BCRYPT_KDF_RAW_SECRET, nullptr, bytes(shared.value), 32, &count,
                          0) == 0 &&
              count == 32,
          "crypto");
    // CNG exports the P-256 agreement little endian. WebCrypto uses the SEC1 byte order.
    std::reverse(shared.value.begin(), shared.value.end());
    Buffer prk{mac(context, shared.value)};
    Key a, b;
    derive(a.value, prk.value, me, peer);
    derive(b.value, prk.value, peer, me);
    tx = std::exchange(a.value, nullptr);
    rx = std::exchange(b.value, nullptr);
}

Cipher::~Cipher() {
    BCryptDestroyKey(tx);
    BCryptDestroyKey(rx);
}

string Cipher::seal(string_view plain) {
    std::lock_guard lock(mutex);
    check(!plain.empty() && plain.size() <= max_frame && outgoing < UINT64_MAX, "crypto");
    string envelope(plain.size() + 24, 0);
    auto seq = ++outgoing;
    for (int i = 7; i >= 0; --i, seq >>= 8)
        envelope[i] = static_cast<char>(seq);
    check(transform(tx, true, plain, envelope.data() + 8, envelope, bytes(envelope) + 8 + plain.size()),
          "crypto");
    return envelope;
}

std::optional<string> Cipher::open(string_view envelope) {
    if (envelope.size() <= 24 || envelope.size() > max_frame + 24)
        return {};
    std::lock_guard lock(mutex);
    uint64_t seq = 0;
    for (unsigned char c : envelope.substr(0, 8))
        seq = (seq << 8) | c;
    if (!seq || (seq <= highest && (highest - seq >= received.size() || received.test(highest - seq))))
        return {};
    string plain(envelope.size() - 24, 0);
    if (!transform(rx, false, envelope.substr(8, plain.size()), plain.data(), envelope,
                   bytes(envelope) + 8 + plain.size()))
        return {};
    if (seq > highest) {
        received <<= (seq - highest);
        highest = seq;
    }
    received.set(highest - seq);
    return plain;
}
} // namespace nl::win
