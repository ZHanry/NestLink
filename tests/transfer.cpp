
#include "transfer.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace nl;
using namespace nl::win;
namespace fs = std::filesystem;

namespace {
struct Scratch {
    fs::path dir = fs::temp_directory_path() / (L"NestLink-Exchange-" + random_name());

    Scratch() { check(fs::create_directory(dir), "temporary directory"); }

    ~Scratch() {
        std::error_code error;
        for (int attempt = 0; attempt < 5; ++attempt) {
            fs::remove_all(dir, error);
            if (error.value() != ERROR_SHARING_VIOLATION)
                break;
            std::this_thread::sleep_for(15ms);
        }
    }
};

void copy(const std::shared_ptr<Transfer>& out, const wstring& destination) {
    check(out != nullptr, "offer");
    auto incoming = Transfer::offer(out->description());
    check(incoming && incoming->receive("unsolicited") < 0 && incoming->accept(destination), "accept");
    std::deque<string> wire;
    auto send = [&](string block) {
        wire.push_back(std::move(block));
        return true;
    };
    check(out->reply(-1, send), "start");
    while (!wire.empty()) {
        check(wire.size() <= 4, "bounded window");
        auto bytes = std::move(wire.front());
        wire.pop_front();
        check(bytes.starts_with("B" + out->id), "id");
        int count = incoming->receive(string_view(bytes).substr(17));
        if (count < 0) {
            auto error = GetLastError();
            std::cerr << "Receive failed with Win32 error " << error << " at size " << out->size << "\n";
        }
        check(count >= 0, "receive");
        check(out->reply(count, send), "acknowledgement");
    }
    check(out->done() && incoming->done() && !out->reply(out->size, send), "finish");
    if (incoming->clipboard)
        check(incoming->contents() == out->contents(), "text");
}
} // namespace

int main() {
    try {
        Scratch test;
        auto input = test.dir / L"测试.bin";
        for (auto n : {0, 1, 32768, 541237}) {
            // A scanner can still be reading the last completed download.
            auto output = test.dir / (L"接收" + std::to_wstring(n) + L".bin");
            auto data = string(n, 'z');
            std::ofstream(input, std::ios::binary).write(data.data(), data.size());
            copy(Transfer::send_file(input.wstring()), output.wstring());
            {
                std::ifstream stream(output, std::ios::binary);
                check(string(std::istreambuf_iterator<char>(stream), {}) == data, "file");
            }
            auto t = Transfer::offer(Transfer::send_file(input.wstring())->description());
            check(!t->accept(output.wstring()), "overwriting an existing file");
            {
                std::ifstream zone(fs::path(output.wstring() + L":Zone.Identifier"), std::ios::binary);
                check(string(std::istreambuf_iterator<char>(zone), {}) == "[ZoneTransfer]\r\nZoneId=3\r\n",
                      "Windows security zone");
            }
        }
        {
            // A local file can appear between accepting an offer and the last chunk.
            auto other = test.dir / L"同名.bin";
            auto offer = Transfer::send_file(input.wstring())->description();
            offer["size"] = 3;
            auto receiver = Transfer::offer(offer);
            check(receiver->accept(other.wstring()), "accept unused name");
            std::ofstream(other, std::ios::binary) << "keep";
            check(receiver->receive(string(4, 0) + "new") < 0 && !receiver->done(), "no replacement");
            receiver.reset();
            {
                std::ifstream stream(other, std::ios::binary);
                check(string(std::istreambuf_iterator<char>(stream), {}) == "keep" &&
                          !fs::exists(other.wstring() + L":Zone.Identifier"),
                      "preserve existing file and metadata");
            }
        }
        copy(Transfer::send_text("你好，NestLink！" + string(40000, ' ')), L"");
        check(!Transfer::send_text(string(70000, 'a')) && !Transfer::send_text(string("a\0b", 3)),
              "text bounds");
        auto offer = Transfer::send_file(input.wstring())->description();
        for (auto bad : {"../file", "D:\\bad", "CON", "file:stream", "bad.", "test\n.txt", "COM3.txt"}) {
            auto check_name = offer;
            check_name["name"] = bad;
            check(!Transfer::offer(check_name), "unsafe offered name");
        }
        const auto output = test.dir / L"unfinished.bin";
        {
            auto incoming = Transfer::offer(offer);
            check(incoming->accept(output.wstring()), "partial");
            check(incoming->receive(string(4, 0) + string(32768, 'a')) == 32768 &&
                      incoming->receive("truncated") < 0,
                  "length");
        }
        {
            auto sender = Transfer::send_text(string(32768, 'A') + string(32768, 'B'));
            auto receiver = Transfer::offer(sender->description());
            check(receiver->accept(L""), "reorder accept");
            std::vector<string> pending;
            auto send = [&](string s) {
                pending.push_back(s.substr(17));
                return true;
            };
            check(sender->reply(-1, send) && pending.size() == 2, "window");
            check(receiver->receive(pending[1]) == 0 && receiver->receive(pending[1]) == 0, "out of order");
            check(sender->retry(Clock::now() + 4s, send) && pending.size() == 4,
                  "retry stalled direct transfer");
            check(receiver->receive(pending[2]) == 65536 && receiver->contents() == sender->contents(),
                  "reordered bytes");
            check(sender->reply(65536, send) && sender->done(), "cumulative ack");
        }
        check(!fs::exists(output), "cancelled download must not be published");
        for (const auto& entry : fs::directory_iterator(test.dir))
            check(entry.path().extension() != L".part", "partial file cleanup");
        std::cout << "PASS: explicit accept, Unicode, empty and multi-block files, MOTW, no overwrite and "
                     "cancel\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
