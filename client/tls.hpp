#pragma once
#include "platform.hpp"

namespace nl::win {
// Wrap a preconnected, address-checked socket. Windows handles certificate and
// host validation. TLS never changes which LAN computer is contacted.
class LocalTls {
    struct State;
    std::unique_ptr<State> state;

public:
    LocalTls(SOCKET socket, const string& host);
    ~LocalTls();
    void send(string_view bytes);
    string receive();
};
} // namespace nl::win
