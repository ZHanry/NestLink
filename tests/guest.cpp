#include "../client/guest.hpp"
#include <iostream>

static int failures = 0;
static void expect(bool ok, const char* what) {
    if (!ok) {
        ++failures;
        std::cerr << "FAILED: " << what << "\n";
    }
}

int main() {
    using namespace nl::guest;
    expect(device_code(L"482 615-930") == std::string("482615930"), "separators");
    expect(device_code(L"\xff14\xff18\xff12 615 930") == std::string("482615930"), "full-width digits");
    expect(device_code(L"012345678") == std::string("012345678"), "leading zero");
    for (auto bad : {L"", L"48261593", L"4826159300", L"48261593a"})
        expect(!device_code(bad), "bad code accepted");
    expect(grouped("482615930") == "482 615 930", "grouping");

    expect(password_ok(L"Abcd2345"), "valid password");
    for (auto bad : {L"", L"Abc2345", L"abcdefgh", L"12345678", L"Abcd 2345", L"Abcd2345!"})
        expect(!password_ok(bad), "bad password accepted");
    expect(password_ok(std::wstring(31, L'a') + L"1"), "32 characters");
    expect(!password_ok(std::wstring(32, L'a') + L"1"), "33 characters");

    Status s;
    expect(!expired(s, 1), "no password cannot expire");
    s.password = true;
    s.until = expiry(1000, 1);
    expect(s.until == 87400 && !expired(s, 87399) && expired(s, 87400), "one-day boundary");
    expect(expiry(0, 3) == 259200 && expiry(0, 7) == 604800, "three and seven days");
    s.until = expiry(1000, 0);
    expect(!expired(s, INT64_MAX), "permanent");

    unsigned seed = 7;
    auto fill = [&](unsigned char* p, std::size_t n) {
        while (n--)
            *p++ = static_cast<unsigned char>((seed = seed * 1103515245u + 12345u) >> 16);
        return true;
    };
    const auto a = random_password(fill), b = random_password(fill);
    expect(a.size() == 12 && a != b, "random password");
    expect(password_ok(std::wstring(a.begin(), a.end())), "random password follows the rule");
    expect(random_password([](unsigned char*, std::size_t) { return false; }).empty(), "random failure");
    expect(random_password([](unsigned char*, std::size_t) { return true; }).empty(), "stuck random source");
    return failures != 0;
}
