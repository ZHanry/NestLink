#include "tls.hpp"
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <winternl.h>
#include <security.h>
#include <schannel.h>

namespace nl::win {
namespace {
SecBuffer block(ULONG type = SECBUFFER_EMPTY, void* ptr = nullptr, size_t n = 0) {
    return {static_cast<unsigned long>(n), type, ptr};
}

template <size_t N> SecBufferDesc buffers(SecBuffer (&list)[N]) {
    return {SECBUFFER_VERSION, static_cast<ULONG>(N), list};
}
} // namespace

struct LocalTls::State {
    SOCKET socket;
    CredHandle credentials{};
    CtxtHandle context{};
    SecPkgContext_StreamSizes sizes{};
    string pending;
    wstring name;
    std::mutex output_lock;

    State(SOCKET s, const string& host)
        : socket(s)
        , name(wide(host)) {
        SecInvalidateHandle(&credentials);
        SecInvalidateHandle(&context);
    }

    ~State() {
        if (SecIsValidHandle(&context))
            DeleteSecurityContext(&context);
        if (SecIsValidHandle(&credentials))
            FreeCredentialsHandle(&credentials);
    }

    void write(const void* source, size_t size) {
        auto bytes = static_cast<const char*>(source);
        while (size) {
            auto count = ::send(socket, bytes, static_cast<int>(size), 0);
            check(count > 0, "stream");
            bytes += count;
            size -= count;
        }
    }

    bool read() {
        char buf[16384];
        auto count = recv(socket, buf, sizeof(buf), 0);
        if (count <= 0)
            return false;
        check(pending.size() + count <= 128 * 1024, "certificate");
        pending.append(buf, count);
        return true;
    }

    void keep_extra(SecBufferDesc& desc) {
        for (ULONG i = 0; i < desc.cBuffers; ++i) {
            auto& b = desc.pBuffers[i];
            if (b.BufferType == SECBUFFER_EXTRA && b.cbBuffer <= pending.size()) {
                pending.erase(0, pending.size() - b.cbBuffer);
                return;
            }
        }
        pending.clear();
    }

    void acquire() {
        SCH_CREDENTIALS config{};
        config.dwVersion = SCH_CREDENTIALS_VERSION;
        config.dwFlags = SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
        TLS_PARAMETERS policy{};
        policy.grbitDisabledProtocols = SP_PROT_TLS1_CLIENT | SP_PROT_TLS1_1_CLIENT;
        config.cTlsParameters = 1;
        config.pTlsParameters = &policy;
        check(AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND,
                                        nullptr, &config, nullptr, nullptr, &credentials,
                                        nullptr) == SEC_E_OK,
              "certificate");
    }

    void handshake(bool first) {
        DWORD timeout = 8000;
        setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));
        constexpr ULONG flags = ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_ALLOCATE_MEMORY |
                                ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT;
        ULONG attributes{};
        bool more = false;
        for (int i = 0; i < 128; ++i) {
            if (more)
                check(read(), "certificate");
            SecBuffer input[] = {block(SECBUFFER_TOKEN, pending.data(), pending.size()), block()};
            SecBuffer output[] = {block(SECBUFFER_TOKEN)};
            auto in = buffers(input), out = buffers(output);
            auto status = InitializeSecurityContextW(&credentials, first ? nullptr : &context, name.data(),
                                                     flags, 0, SECURITY_NATIVE_DREP, first ? nullptr : &in,
                                                     0, &context, &out, &attributes, nullptr);
            std::unique_ptr<void, decltype(&FreeContextBuffer)> token(output[0].pvBuffer,
                                                                      FreeContextBuffer);
            if (status == SEC_E_INCOMPLETE_MESSAGE) {
                more = true;
                continue;
            }
            check(status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED, "certificate");
            if (output[0].cbBuffer)
                write(output[0].pvBuffer, output[0].cbBuffer);
            keep_extra(in);
            if (status == SEC_E_OK) {
                check((attributes & ISC_RET_CONFIDENTIALITY) &&
                          QueryContextAttributesW(&context, SECPKG_ATTR_STREAM_SIZES, &sizes) == SEC_E_OK &&
                          sizes.cbMaximumMessage > 0 && sizes.cbMaximumMessage <= chunk,
                      "certificate");
                timeout = 0;
                setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&timeout),
                           sizeof(timeout));
                return;
            }
            first = false;
            more = pending.empty();
        }
        throw Failure("certificate");
    }
};

LocalTls::LocalTls(SOCKET socket, const string& host)
    : state(std::make_unique<State>(socket, host)) {
    state->acquire();
    state->handshake(true);
}

LocalTls::~LocalTls() = default;

void LocalTls::send(string_view bytes) {
    while (!bytes.empty()) {
        std::lock_guard lock(state->output_lock);
        auto& sizes = state->sizes;
        auto n = std::min<size_t>(bytes.size(), sizes.cbMaximumMessage);
        string frame(sizes.cbHeader + n + sizes.cbTrailer, 0);
        auto data = frame.data() + sizes.cbHeader;
        memcpy(data, bytes.data(), n);
        SecBuffer parts[] = {block(SECBUFFER_STREAM_HEADER, frame.data(), sizes.cbHeader),
                             block(SECBUFFER_DATA, data, n),
                             block(SECBUFFER_STREAM_TRAILER, data + n, sizes.cbTrailer), block()};
        auto desc = buffers(parts);
        check(EncryptMessage(&state->context, 0, &desc, 0) == SEC_E_OK, "stream");
        state->write(frame.data(), parts[0].cbBuffer + parts[1].cbBuffer + parts[2].cbBuffer);
        bytes.remove_prefix(n);
    }
}

string LocalTls::receive() {
    auto& pending = state->pending;
    bool more = pending.empty();
    for (;;) {
        if (more && !state->read())
            return {};
        SecBuffer parts[] = {block(SECBUFFER_DATA, pending.data(), pending.size()), block(), block(),
                             block()};
        auto desc = buffers(parts);
        // A post-handshake TLS message can update the context and write a response.
        // Leave the socket read outside this lock so uploads and downloads can overlap.
        std::lock_guard lock(state->output_lock);
        auto status = DecryptMessage(&state->context, &desc, 0, nullptr);
        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            more = true;
            continue;
        }
        if (status == SEC_I_CONTEXT_EXPIRED)
            return {};
        check(status == SEC_E_OK || status == SEC_I_RENEGOTIATE, "stream");
        string result;
        for (const auto& b : parts)
            if (b.BufferType == SECBUFFER_DATA && b.cbBuffer)
                result.append(static_cast<char*>(b.pvBuffer), b.cbBuffer);
        state->keep_extra(desc);
        if (status == SEC_I_RENEGOTIATE)
            state->handshake(false); // Includes TLS 1.3 session tickets.
        if (!result.empty())
            return result;
        more = pending.empty();
    }
}
} // namespace nl::win
