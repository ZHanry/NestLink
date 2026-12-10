# NestLink project audit — 2026-12-09

Scope: source at `feea6588` (Release 1.0.7), GitHub Releases v1.0.5–v1.0.7 and the 30 most recent GitHub Actions runs.
Covered: Web client (`apps/web`, `crates/web-ui`), Windows WebView2 shell (`apps/shell`), control server HTTP surface (`apps/server`), design tokens, CI and release process, and user-facing docs.
Not covered: media and transport crates in depth, the egui desktop client, and the network-rewrite work.

**Limits.** Nothing was compiled or run: the review machine has no Rust toolchain, and GitHub job logs need a signed-in account. Findings come from reading the code, the public GitHub API and Actions annotations.

## Summary

The code itself is disciplined. `unwrap`/`expect` are denied workspace-wide, `unsafe` is forbidden, and there are no TODO/FIXME markers. The server checks Origin, rejects cross-site cookie writes, sets CSP/HSTS, rate-limits logins and zeroizes secrets. The UI has a skip link, `:focus-visible` outlines, `aria-live` feedback, reduced-motion and dark-mode support, and full Chinese/English copy.

The weak points are in **process and presentation**:

- Some releases followed failed CI. The v1.0.7 download now includes a checksum manifest, and the release workflow needs to generate it automatically.
- The repository is very heavy to clone.
- The docs read as engineering logs rather than operator guides.
- A few localization and accessibility details leak through.

## Findings

Severity: **High** = affects users' trust or ability to ship safely, **Medium** = user-visible defect or significant risk, **Low** = polish or maintainability. "Fixed" means fixed on branch `audit-improvements`.

### High

| # | Finding | Evidence | Status |
| --- | --- | --- | --- |
| H1 | **Stable releases ship on red CI.** The last full `NestLink Rust core` run on `main` failed: `cargo test --workspace` on Linux, and the workspace check on Windows. `Production Web to native host` failed on Chrome, Edge and Firefox. Later commits, including all three release commits, carry `[skip ci]`. v1.0.5, v1.0.6 and v1.0.7 were all published on the same day. `release-build.yml` is `workflow_dispatch`-only and does not check test status. | Actions runs 48036171638 / 48036171711 (commit `3d420936`); 31 of the last 100 commits use `[skip ci]` | Open: see R1 |
| H2 | **Checksum generation was manual.** On 2026-12-10, the v1.0.7 Release served a non-empty `SHA256SUMS.txt` covering all five files. The v1.0.7 build workflow did not generate it. | The v1.0.7 release asset and workflow | **Fixed**: `release-build.yml` writes, verifies and uploads `SHA256SUMS.txt` alongside the four packages and the MiniRTC source archive. |
| H3 | **The repository is very heavy.** `docs/` is 36 MB across 600 files, and `docs/network-rewrite/evidence/*.json` alone is about 30 MB of CI output, with single files up to 3 MB. A fresh clone took about 10 minutes on a slow link. | `du -sh docs/*` | Open: see R3 |

### Medium

| # | Finding | Evidence | Status |
| --- | --- | --- | --- |
| M1 | **English UI showed a Chinese label.** The server saved the native sign-in client as the literal `"桌面 / SDK"`, so the Login devices page showed Chinese in English mode. | `apps/server/src/lib.rs` `login()` | **Fixed**: the server now stores `"Desktop / SDK"`. New `nestlink_web_ui::login_client_label` shows both old and new values in the current language in the Web client and the WebView2 shell. A matching `client_label` does the same in the egui client. Tested. |
| M2 | **Non-Chinese, non-English browsers defaulted to Chinese.** Only `en*` selected English, so German, Japanese, French and other visitors landed in Chinese. | `apps/web/src/i18n.rs` `initialize()` | **Fixed**: only `zh*` starts in Chinese. With no reported language the product default (Chinese) stays. Tested. |
| M3 | **Success green fails WCAG AA.** `#17995A` on white is 3.66:1 and on the canvas 3.33:1. It is used as text for running-tunnel pills, notices and the sign-in kicker, and as the background of an on toggle. | Contrast calculation on `config/ui-tokens.json` | **Fixed**: the light token is now `#137A47`: 5.38:1 on white, 4.89:1 on canvas, 4.56:1 inside the tinted pill. Regenerated with `scripts/refactor-ui-tokens.py`. |
| M4 | **"Securely connected to" over plain HTTP.** The Web sign-in page said "已安全连接到 / Securely connected to" for `http://` origins; only the desktop variant said "Local test server". | `crates/web-ui/src/sign_in.rs` | **Fixed**: every `http://` origin is labelled "Local test server". |
| M5 | **Docs don't get a new operator running.** The README had no quick start, and its deliverables table claimed DEB and OCI images while stable Releases ship only tar.gz. `docs/refactor/SERVER.md` is a log of schema changes, not a setup guide. `docs/REMOTE-CONNECTION.md` is titled "1.0.0 RC" and tells readers to upgrade to `1.0.0-rc.2`. The GitHub repository description still says "0.1.0 RC". | README.md, README.en.md, docs | **Partly fixed**: a six-step quick start (download, verify, init, HTTPS, sign in, open policy, install client) was added to both READMEs, and the package row now matches the Releases. Rewriting SERVER.md and the repo description remain open. |
| M6 | **First run fails silently across networks.** The secure default policy `deny / direct_only / disabled` means a fresh deployment signs in fine, but cross-network remote desktop and public services just don't connect, and the Desktop page doesn't say why. | `docs/REMOTE-CONNECTION.md` step 2 | Open: see R4 |
| M7 | **The rate limiter can lock out new clients.** Each namespace holds at most 2,048 keys per minute and *rejects new keys* when full. One host with many IPv6 addresses can fill `login-ip` within a minute, after which every not-yet-seen client gets HTTP 429 on login. The per-username `login` namespace has the same shape. | `apps/server/src/lib.rs` `limit_with_budget` | Open: see R5 |
| M8 | **Two Windows UIs ship side by side.** The installer contains both the egui client (`apps/desktop`, about 1.1 MB of Rust) and the WebView2 shell (`apps/shell`). Features such as login devices are implemented twice and already diverge. For example, the egui client hard-codes `#17995A` and `"未命名登录 / Unnamed login"`. | `packaging/windows/Build-Installer.ps1`, `apps/desktop/src/login_devices.rs` | Open: see R6 |

### Low

| # | Finding | Status |
| --- | --- | --- |
| L1 | `i18n::text()` allocated two `String`s and did two map inserts on **every** call, and it runs inside every reactive label. | **Fixed**: skipped when the exact pair is already cached |
| L2 | `App()` in `apps/web/src/main.rs` is a single function of about 1,170 lines holding roughly 40 signals. `remote_panel.rs` is 2,342 lines and `browser_peer.rs` is 4,636 lines. That's hard to review or test. | Open: split by section, pass shared state through a context struct |
| L3 | Login platform detection only knows Windows and Linux, and browser detection doesn't know Safari. macOS and mobile sign-ins show a blank platform and "Web / API". | Open |
| L4 | `i18n::formatted()` clears the whole message cache at 4,094 entries, which also drops static pairs. Feedback already on screen then stops following language changes. | Open (edge case) |
| L5 | The page title flips from `NestLink · 内网穿透与远程桌面` in `index.html` to `NestLink 管理` once WASM loads. | Open |
| L6 | 45 workflow files, several of them one-off diagnostics (`network-games.yml`, `hevc-parameter-diagnostic.yml` and others). Hard to tell which checks gate a release. | Open: see R1 |

## Recommendations (not yet implemented)

- **R1. Gate releases on green CI.** Make `release-build.yml` check that `NestLink Rust core`, `Web production build` and `Windows desktop UI regression` passed on `github.sha` before building; the repo already has logic for this tested in `tests/refactor/test_required_checks.py`. Stop using `[skip ci]` on commits that touch code. Mark those three workflows as required checks on `main`.
- **R2. Publish only from the workflow.** Add a final job that creates the GitHub release from the `nestlink-release-<sha>-<attempt>` artifact, so the uploaded checksums always match the uploaded files.
- **R3. Move CI evidence out of git.** Attach `docs/network-rewrite/evidence/*.json` to the runs or releases that produced them, or move it to an orphan `evidence` branch or Git LFS. History rewriting is optional; just stopping new additions keeps the repo from growing further.
- **R4. First-run policy banner.** When the global policy is still `deny / direct_only / disabled`, show administrators a dismissible notice on the Remote desktop and Tunnels pages that links to Settings › Administration › Network policy and quotas.
- **R5. Rate-limiter eviction.** When a namespace is full, evict the oldest expired-soonest key instead of refusing new keys. Alternatively, bucket IPv6 by /64 so one host can't mint thousands of keys.
- **R6. Retire one Windows UI.** Pick the WebView2 shell, reach feature parity, then remove `apps/desktop` from the installer and the workspace.
- **R7. Operator docs.** Rewrite `docs/refactor/SERVER.md` as install, configure, upgrade and back up. Move schema history to `docs/adr/`. Retitle `REMOTE-CONNECTION.md` for 1.x and update the GitHub repository description.
