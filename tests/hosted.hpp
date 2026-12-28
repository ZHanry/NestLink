#pragma once
#include "platform.hpp"

namespace nl::win::test {
inline bool hosted_runner() {
    auto matches = [](const wchar_t* name, wstring_view expected) {
        wchar_t value[64]{};
        return GetEnvironmentVariableW(name, value, 64) == expected.size() && value == expected;
    };
    return matches(L"GITHUB_ACTIONS", L"true") && matches(L"NESTLINK_RUNNER", L"github-hosted") &&
           matches(L"RUNNER_OS", L"Windows") && matches(L"GITHUB_EVENT_NAME", L"workflow_dispatch");
}
} // namespace nl::win::test
