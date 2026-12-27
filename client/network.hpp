#pragma once
#include "connection.hpp"

namespace nl::win {
class Adapter {
    std::mutex mutex;
    std::deque<string> inbound;
    std::function<void(string)> active;
    Handle stopping{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Handle data{CreateEventW(nullptr, TRUE, FALSE, nullptr)};

public:
    const int network;
    const IP address;
    std::atomic<bool> ready{};

    Adapter(int network, IP address)
        : network(network)
        , address(address) {}

    void bind(std::function<void(string)> session);
    void stop();
    void feed(string bytes);
    void run(const Notify& notify);
};

bool elevated();
bool installed();
int adapter_main(wstring_view pid, wstring_view nonce, wstring_view address);
} // namespace nl::win
