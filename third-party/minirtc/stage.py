"""Stage the pinned source tree for a replaceable MiniRTC shared library."""
from pathlib import Path
import json
import shutil
import subprocess
import sys

adapter = Path(__file__).resolve().parent
source = Path(sys.argv[1]).resolve(strict=True)
manifest = json.loads((adapter / "UPSTREAM.json").read_text())
revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
if revision != manifest["revision"]:
    raise SystemExit("MiniRTC checkout does not match UPSTREAM.json")
project = source / "xmake.lua"
recipe = project.read_text(encoding="utf-8")
old = 'target("minirtc")\n    set_kind("static")'
new = '''target("nestlink_minirtc")
    set_kind("shared")
    add_defines("NL_RTC_BUILD")
    add_files("nestlink/nestlink_minirtc.cpp")
    add_includedirs("nestlink")
'''
if recipe.count(old) != 1:
    raise SystemExit("unexpected MiniRTC build target")
recipe = recipe.replace(old, new)
recipe = '''set_policy("package.precompiled", false)
set_policy("package.keep_source", true)
add_repositories("nestlink-locked " .. path.join(os.projectdir(), "../xmake-packages"))
''' + recipe
libyuv_config = '    add_requireconfs("libyuv", {configs = {toolchains = "clang-cl"}})'
if recipe.count(libyuv_config) != 1:
    raise SystemExit("unexpected Windows x64 toolchain configuration")
# dav1d 1.4.3 uses __has_include_next in its C11 atomics shim. clang-cl
# implements that operator and uses the same x64 MSVC ABI as the other packages.
recipe = recipe.replace(libyuv_config, libyuv_config + '''
    add_requireconfs("dav1d", {configs = {toolchains = "clang-cl"}})
    add_requireconfs("**.python", {system = true})''')
project.write_text(recipe, encoding="utf-8")
overlay = source / "nestlink"
overlay.mkdir()
for filename in ("nestlink_minirtc.cpp", "nestlink_minirtc.h", "browser_channels.inc", "UPSTREAM.json"):
    shutil.copy2(adapter / filename, overlay / filename)

connection = source / "src/pc/datachannel_connection.cpp"
header = connection.with_suffix(".h")
declarations = header.read_text(encoding="utf-8")
anchor = "  int Init() override;"
assert declarations.count(anchor) == 1
header.write_text(declarations.replace(anchor, anchor + '''
  bool NestLinkSelectedPair(std::string& local_line, std::string& remote_line) const {
    if (!dc_transport_) return false;
    ::rtc::Candidate local, remote;
    if (!dc_transport_->GetPeerConnection()->getSelectedCandidatePair(&local, &remote)) return false;
    local_line = local.candidate();
    remote_line = remote.candidate();
    return true;
  }'''), encoding="utf-8")
code = connection.read_text(encoding="utf-8")
direction = "setDirection(::rtc::Description::Direction::SendRecv)"
assert code.count(direction) == 2
code = code.replace(direction, "setDirection(::rtc::Description::Direction::SendOnly)")
old = '  dc_transport_->SendVideoFrame(video_frame, stream_id);\n  return 0;'
assert code.count(old) == 1
code = code.replace(old, '  return dc_transport_->SendVideoFrame(video_frame, stream_id);')
start = code.index("    // Keep existing control/input aliases")
end = code.index("    dc_transport->GetPeerConnection()->setLocalDescription();", start)
code = code[:start] + '#include "../../nestlink/browser_channels.inc"\n' + code[end:]
gather = 'LOG_INFO("Gathering state: Complete");'
assert code.count(gather) == 1
code = code.replace(gather, '''if (auto sink = wws.lock()) {
              sink->Send(json{{"type","gather_complete"}}.dump());
            }''')
route = 'clock, peer_connection, info_.user_id, remote_user_id, offer_peer_,\n      callbacks_.on_selected_route'
assert code.count(route) == 1
code = code.replace(route, '''clock, peer_connection, info_.user_id, remote_user_id, offer_peer_,
      [wws, wpc = make_weak_ptr(peer_connection)](bool) {
        auto sink = wws.lock();
        auto pc = wpc.lock();
        ::rtc::Candidate local, remote;
        if (sink && pc && pc->getSelectedCandidatePair(&local, &remote)) {
          const bool relay = local.type() == ::rtc::Candidate::Type::Relayed ||
                             remote.type() == ::rtc::Candidate::Type::Relayed;
          sink->Send(json{{"type","selected_pair"},{"relay",relay},{"local",local.candidate()},
                          {"remote",remote.candidate()}}.dump());
        }
      }''')
connection.write_text(code, encoding="utf-8")


def edit(relative, replacements):
    path = source / relative
    content = path.read_text(encoding="utf-8")
    for before, after in replacements:
        if content.count(before) != 1:
            raise RuntimeError(f"unexpected pinned source in {relative}: {before}")
        content = content.replace(before, after)
    path.write_text(content, encoding="utf-8")


edit("src/ice/ice_agent.cpp", [
    ("const bool enable_upnp =\n        !direct_policy_.enabled() && !IsTurnForced(turn_mode_);",
     "const bool enable_upnp = false; // Router mappings require local approval in NestLink."),
])
edit("src/pc/minirtc_connection.cpp", [
    ('if (info_.direct_policy.enabled() && ice_status == "ready") return;',
     'if (info_.enable_srtp && ice_status == "ready") return;'),
])
edit("src/transport/ice_transport.cpp", [
    ("      if (direct_policy_.enabled()) {\n        if (!ice_transport_controller_->IsSrtpActive())",
     "      if (enable_srtp_) {\n        if (!ice_transport_controller_->IsSrtpActive())"),
    ("  if (on_selected_route_ && previous !=", '''  if (ice_ws_transport_) {
    ice_ws_transport_->Send(json{{"type","native_pair"},{"relay",relay},
      {"local",local_address},{"remote",remote_address}}.dump());
  }
  if (on_selected_route_ && previous !='''),
])
edit("src/transport/ice_transport.h", [
    ("  int DestroyIceTransmission();", '''  int DestroyIceTransmission();
  bool NestLinkSelectedPair(std::string& local, std::string& remote) {
    std::lock_guard lock(selected_pair_mutex_);
    local = local_endpoint_;
    remote = remote_endpoint_;
    return !local.empty() && !remote.empty();
  }'''),
])
edit("src/pc/minirtc_connection.h", [
    ("  int Init() override;", '''  int Init() override;
  bool NestLinkSelectedPair(std::string& local, std::string& remote) const {
    return ice_transport_ && ice_transport_->NestLinkSelectedPair(local, remote);
  }'''),
])
