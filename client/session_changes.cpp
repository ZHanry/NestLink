#include "session_changes.hpp"

namespace nl::win {
namespace {
const Output* find_display(const std::vector<Output>& list, const wstring& id) {
    for (const auto& output : list)
        if (!id.empty() && output.identity == id)
            return &output;
    return nullptr;
}

bool known_scale(int n) {
    return std::find(scale_steps.begin(), scale_steps.end(), n) != scale_steps.end();
}
} // namespace

bool SessionChanges::save() const {
    if (empty())
        return port.save(nullptr);
    Json data = {{"virtual", utf8(virtual_id)}, {"audio", Json::array()}, {"displays", Json::array()}};
    for (const auto& endpoint : muted)
        data["audio"].push_back(utf8(endpoint));
    for (const auto& [id, e] : edits)
        data["displays"].push_back({{"id", utf8(id)},
                                    {"w", e.initial.width},
                                    {"h", e.initial.height},
                                    {"nextW", e.applied.width},
                                    {"nextH", e.applied.height},
                                    {"dpi", e.dpi},
                                    {"set", e.set_dpi}});
    return port.save(data);
}

bool SessionChanges::load(const Json& data) {
    if (!empty() || !data.is_object() || !data.contains("audio") || !data.contains("displays") ||
        !data["audio"].is_array() || !data["displays"].is_array() || data["audio"].size() > 64 ||
        data["displays"].size() > 32 || str(data, "virtual").size() > 1024)
        return false;
    std::set<wstring> endpoints;
    std::map<wstring, Previous> entries;
    for (const auto& j : data["audio"]) {
        if (!j.is_string() || j.get_ref<const string&>().size() > 1024 ||
            j.get_ref<const string&>().empty())
            return false;
        endpoints.insert(wide(j.get_ref<const string&>()));
    }
    for (const auto& j : data["displays"]) {
        const auto id = wide(str(j, "id"));
        Previous e{{number(j, "w"), number(j, "h")},
                   {number(j, "nextW"), number(j, "nextH")},
                   number(j, "dpi"),
                   number(j, "set")};
        if (id.empty() || id.size() > 1024 || !e.initial.valid() ||
            (e.applied != Resolution{} && !e.applied.valid()) ||
            (e.set_dpi && (!known_scale(e.set_dpi) || !known_scale(e.dpi))))
            return false;
        entries.emplace(id, e);
    }
    muted = std::move(endpoints);
    edits = std::move(entries);
    virtual_id = wide(str(data, "virtual"));
    return true;
}

bool SessionChanges::silence() {
    auto list = port.audio();
    if (!list || list->empty() || list->size() > 64)
        return false;
    for (const auto& [id, silent] : *list) {
        if (!silent && observed.contains(id)) {
            // A local unmute wins. Do not keep fighting the user's mixer.
            muted.erase(id);
            sound();
            return false;
        }
        observed.insert(id);
        if (silent)
            continue;
        muted.insert(id);
        if (muted.size() > 64 || !save() || !port.mute(id, true)) {
            sound();
            return false;
        }
    }
    return true;
}

bool SessionChanges::sound() {
    observed.clear();
    if (muted.empty())
        return true;
    auto endpoints = port.audio();
    if (!endpoints)
        return false;
    std::erase_if(muted, [&](const wstring& id) {
        auto it = endpoints->find(id);
        return it != endpoints->end() && (!it->second || port.mute(id, false));
    });
    return save() && muted.empty();
}

bool SessionChanges::change(const Output& target, const Json& choice) {
    const auto id = target.identity;
    if (id.empty() || id.size() > 1024 || (edits.size() >= 32 && !edits.contains(id)))
        return false;
    auto requested = setting_request(choice, target.modes, target.scales);
    if (!requested)
        return false;
    const bool mode = str(choice, "option") == "mode";
    const Resolution next{number(choice, "width"), number(choice, "height")};
    const int dpi = number(choice, "scale");
    if (!mode && str(choice, "option") != "scale")
        return false;
    if (mode ? target.info.size == next : target.info.scale == dpi)
        return true;
    auto [it, inserted] = edits.try_emplace(id, Previous{target.info.size, {}, target.info.scale, 0});
    const Previous old = it->second;
    auto& e = it->second;
    if (mode)
        e.applied = next;
    else {
        if (!e.set_dpi)
            e.dpi = target.info.scale;
        e.set_dpi = dpi;
    }
    if (!save() || !(mode ? port.mode(target, next) : port.scale(target, dpi))) {
        it->second = old;
        if (inserted)
            edits.erase(it);
        save();
        return false;
    }
    // Windows can finish a DPI notification after the setter returns.
    for (int attempt = 0; attempt < 12; ++attempt) {
        auto list = port.outputs();
        auto now = find_display(list, id);
        if (now && (mode ? now->info.size == next : now->info.scale == dpi))
            return true;
        Sleep(65);
    }
    restore_displays(id);
    return false;
}

bool SessionChanges::restore(const wstring& id) {
    auto list = port.outputs();
    const auto* current = find_display(list, id);
    if (!current)
        return false;
    auto& change = edits.at(id);
    // A local monitor change takes precedence. Never apply an old mode to
    // a newly connected output with a reused DISPLAY number.
    if (change.applied.valid() && current->info.size == change.applied &&
        current->info.size != change.initial) {
        if (!port.mode(*current, change.initial))
            return false;
        list = port.outputs();
        current = find_display(list, id);
        if (!current || current->info.size != change.initial)
            return false;
    }
    change.applied = {};
    if (change.set_dpi && current->info.scale == change.set_dpi && current->info.scale != change.dpi) {
        if (!port.scale(*current, change.dpi))
            return false;
        for (int attempt = 0; attempt < 12; ++attempt) {
            list = port.outputs();
            current = find_display(list, id);
            if (current && current->info.scale == change.dpi)
                return true;
            Sleep(65);
        }
        return false;
    }
    return true;
}

bool SessionChanges::restore_displays(const wstring& only) {
    bool ok = true;
    for (auto it = edits.begin(); it != edits.end();) {
        if (!only.empty() && it->first != only) {
            ++it;
            continue;
        }
        if (restore(it->first))
            it = edits.erase(it);
        else {
            ok = false;
            ++it;
        }
    }
    return save() && ok;
}
} // namespace nl::win
