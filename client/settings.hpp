#pragma once
#include "display.hpp"

namespace nl::win {
// One same-user guard per currently authorized desktop. Its lifetime is
// independent of the UI so parent process death also runs the rollback.
class SettingsLink {
public:
    virtual ~SettingsLink() = default;
    virtual void run(const Notify& notify) = 0;
    virtual bool request(Json command) = 0;
    virtual void close(bool revoke) = 0;
};

// A revocation must survive a driver stall, a closed pipe and loss of
// the parent process. Both processes retain the same one-way signal.
inline wstring settings_disarm(wstring_view nonce) {
    return LR"(Local\NestLink.Disarm-)" + wstring(nonce);
}

std::shared_ptr<SettingsLink> make_settings_link();
bool virtual_driver_present();
int settings_main(wstring_view parent, wstring_view nonce);
int driver_setup(bool install);
void recover_settings();

inline bool changes_display(string_view option) {
    return option == "mode" || option == "scale" || option == "super" || option == "restore";
}
} // namespace nl::win
