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
    Json data = {{"virtual", utf8(virtual_id.path)},
                 {"arrival", virtual_id.arrival},
                 {"audio", Json::array()},
                 {"displays", Json::array()}};
    for (const auto& endpoint : muted)
        data["audio"].push_back(utf8(endpoint));
    for (const auto& [id, e] : edits)
        data["displays"].push_back({{"id", utf8(id)},
                                    {"w", e.initial.width},
                                    {"h", e.initial.height},
                                    {"nextW", e.applied.width},
                                    {"nextH", e.applied.height},
                                    {"priorW", e.prior.width},
                                    {"priorH", e.prior.height},
                                    {"priorDpi", e.prior_dpi},
                                    {"dpi", e.dpi},
                                    {"set", e.set_dpi}});
    return port.save(data);
}

bool SessionChanges::load(const Json& data) {
    if (!empty() || !data.is_object() || !data.contains("audio") || !data.contains("displays") ||
        !data["audio"].is_array() || !data["displays"].is_array() || data["audio"].size() > 64 ||
        data["displays"].size() > 32 || str(data, "virtual").size() > 1024)
        return false;
    VirtualMark mark{wide(str(data, "virtual")), 0};
    if (!mark.empty()) {
        if (!data.contains("arrival") || !data["arrival"].is_number_unsigned() ||
            !(mark.arrival = data["arrival"].get<uint64_t>()) ||
            mark.path.find_first_of(L"\r\n") != wstring::npos)
            return false;
    }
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
                   {number(j, "priorW"), number(j, "priorH")},
                   number(j, "dpi"),
                   number(j, "set"),
                   number(j, "priorDpi")};
        if (id.empty() || id.size() > 1024 || !e.initial.valid() ||
            (e.applied != Resolution{} && !e.applied.valid()) ||
            (e.prior != Resolution{} && !e.prior.valid()) ||
            (e.prior_dpi && (!known_scale(e.prior_dpi) || !known_scale(e.dpi))) ||
            (e.set_dpi && (!known_scale(e.set_dpi) || !known_scale(e.dpi))) || entries.contains(id))
            return false;
        entries.emplace(id, e);
    }
    muted = std::move(endpoints);
    edits = std::move(entries);
    for (const auto& entry : edits)
        carried.insert(entry.first);
    virtual_id = std::move(mark);
    return true;
}

bool SessionChanges::attached(VirtualMark id) {
    if (id.empty() || !id.arrival || !virtual_id.empty())
        return false;
    virtual_id = std::move(id);
    return save();
}

bool SessionChanges::detached() {
    if (virtual_id.empty())
        return true;
    // A later virtual display can reuse the same path. Its settings
    // don't belong to us, even if its mode matches the old one.
    edits.erase(virtual_id.identity());
    carried.erase(virtual_id.identity());
    virtual_id = {};
    return save();
}

bool SessionChanges::silence() {
    auto list = port.audio();
    if (!list || list->empty() || list->size() > 64)
        return false;
    for (const auto& [id, silent] : *list) {
        if (!silent && observed.contains(id)) {
            // A local unmute wins. Do not keep fighting the user's mixer.
            // Let sound() retire the entry and update durable state,
            // even if this was the only endpoint we muted.
            sound();
            return false;
        }
        observed.insert(id);
        if (silent)
            continue;
        if (id.empty() || utf8(id).size() > 1024 || (muted.size() >= 64 && !muted.contains(id))) {
            sound();
            return false;
        }
        muted.insert(id);
        if (!save() || !port.mute(id, true)) {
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
    bool ok = true;
    const auto count = muted.size();
    std::erase_if(muted, [&](const wstring& id) {
        auto it = endpoints->find(id);
        if (it == endpoints->end())
            return false; // Unplugged. Retain for its next arrival.
        if (!it->second || port.mute(id, false))
            return true;
        ok = false;
        return false;
    });
    return (muted.size() == count || save()) && ok;
}

bool SessionChanges::change(const Output& target, const Json& choice) {
    const auto id = target.identity;
    if (id.empty() || id.size() > 1024 || carried.contains(id) ||
        (edits.size() >= 32 && !edits.contains(id)))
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
    auto [it, inserted] = edits.try_emplace(id, Previous{target.info.size, {}, {}, target.info.scale});
    const Previous old = it->second;
    auto& e = it->second;
    if (mode) {
        e.prior = e.applied;
        e.applied = next;
    } else {
        if (!known_scale(e.dpi))
            e.dpi = target.info.scale;
        e.prior_dpi = e.set_dpi;
        e.set_dpi = dpi;
    }
    // Preserve both possible states if the process dies between preparing
    // the journal and completing a second change on this display.
    if (!save()) {
        it->second = old;
        if (inserted)
            edits.erase(it);
        return false;
    }
    const bool accepted = mode ? port.mode(target, next) : port.scale(target, dpi);
    for (int attempt = 0; attempt < 16; ++attempt) {
        auto list = port.outputs();
        const auto* now = find_display(list, id);
        if (now && (mode ? now->info.size == next : now->info.scale == dpi)) {
            e.prior = {};
            e.prior_dpi = 0;
            // Windows can choose a different recommended scale after a
            // resolution change. Keep the first baseline, in either order.
            if (mode && now->info.scale != target.info.scale && known_scale(e.dpi) &&
                known_scale(now->info.scale))
                e.set_dpi = now->info.scale;
            if (accepted && save())
                return true;
            break;
        }
        if (!accepted && now && now->info == target.info) {
            it->second = old;
            if (inserted)
                edits.erase(it);
            save();
            return false;
        }
        Sleep(65);
    }
    restore_displays(id);
    return false;
}

SessionChanges::Result SessionChanges::restore(const wstring& id) {
    auto list = port.outputs();
    const auto* current = find_display(list, id);
    if (!current)
        return list.empty() ? Result::failed : Result::absent;
    auto& change = edits.at(id);
    auto own_dpi = [&] {
        return current->info.scale &&
               (current->info.scale == change.set_dpi || current->info.scale == change.prior_dpi);
    };
    bool ours = own_dpi();
    // Preserve local overrides. A reused DISPLAY number cannot stand in
    // for an absent monitor, even when both offer the same mode.
    if ((current->info.size == change.applied || current->info.size == change.prior) &&
        current->info.size != change.initial) {
        if (!port.mode(*current, change.initial))
            return Result::failed;
        for (int i = 0; i < 16; ++i) {
            list = port.outputs();
            current = find_display(list, id);
            if (current && current->info.size == change.initial)
                break;
            Sleep(65);
        }
        if (!current || current->info.size != change.initial)
            return Result::failed;
    }
    change.applied = change.prior = {};
    if ((change.set_dpi || change.prior_dpi) && !current->info.scale)
        return Result::failed;
    if (!(ours || own_dpi()) || current->info.scale == change.dpi)
        return Result::done;
    if (!known_scale(current->info.scale))
        return Result::failed;
    change.set_dpi = current->info.scale;
    change.prior_dpi = 0;
    if (!save() || !port.scale(*current, change.dpi))
        return Result::failed;
    for (int i = 0; i < 16; ++i) {
        list = port.outputs();
        current = find_display(list, id);
        if (current && current->info.scale == change.dpi)
            return Result::done;
        Sleep(65);
    }
    return Result::failed;
}

bool SessionChanges::restore_displays(const wstring& only) {
    bool ok = true;
    for (auto it = edits.begin(); it != edits.end();) {
        // Only the caller which just established ownership of the virtual
        // target may restore its mode. Unresolved ownership is never guessed.
        if ((!only.empty() && it->first != only) ||
            (only.empty() && !virtual_id.empty() && it->first == virtual_id.identity())) {
            ++it;
            continue;
        }
        const auto result = restore(it->first);
        if (result == Result::done) {
            carried.erase(it->first);
            it = edits.erase(it);
        } else {
            carried.insert(it->first);
            ok = ok && result == Result::absent;
            ++it;
        }
    }
    return save() && ok;
}

bool SessionChanges::settle(bool force) {
    if (carried.empty())
        return true;
    std::set<wstring> present;
    for (const auto& o : port.outputs())
        present.insert(o.identity);
    if (present == std::exchange(last, present) && !force)
        return true;
    bool ok = true;
    for (const auto& id : std::set<wstring>(carried))
        if (present.contains(id) && (virtual_id.empty() || id != virtual_id.identity()))
            ok = restore_displays(id) && ok;
    return ok;
}
} // namespace nl::win
