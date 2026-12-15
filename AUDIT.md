# HISTORICAL SNAPSHOT — audited pre-removal version

The audit below describes obsolete pre-removal code. The ChatGPT agent, SQLite state and status tool features were subsequently removed from the Yesko source. It is retained for provenance, not as a current inventory.

# Yesko — Senior Engineering Audit

- **Commit audited:** `main` @ `139c1ab` ("Fix release packaging, Rust CI, and Android quickstart after audit")
- **Date:** 2026-12-13
- **Scope:** the whole repository. Each shipped binary's code path was read in full; dormant code was sampled.
- **Threat model:** a **personal, single-user tool** running on the owner's own machine. It is not a public service. The main risks are:
  1. An AI agent tricked by a malicious file, web page or tool output into reading the owner's secrets ("prompt injection").
  2. Correctness and reliability problems that make the tool useless or misleading.
  3. Maintainability.

  Multi-tenant and hostile-internet scenarios are ranked lower.

---

## 1. Executive summary

**Overall:** the code is careful and well tested, but much of it isn't wired into anything yet. The shipped read-only path is defensive: inode pinning through `O_PATH`, re-verification through `/proc/self/fd`, bounded frames, constant-time compares and PKCE S256 only. CI is green.

The main problems for personal use are:

1. **Your secrets are readable.** With the root set to your home directory, 15 of 19 common credential files can be read by the agent, including an SSH private key (`id_ecdsa`), `.netrc`, `.pgpass`, `.kube/config`, `.docker/config.json`, `gh` tokens and `.bash_history` (**H1**).
2. **The shipped systemd unit does nothing.** The server exits as soon as it starts. If it ever did work, it would expose all of `$HOME` (**H2**).
3. **The remote web gateway isn't usable day to day.** Tokens last 5 minutes, there's no refresh, and every renewal needs a manual CLI approval (**H3**).
4. **About two-thirds of the source is dead weight for now.** Roughly 23k of 35k source lines can't be reached from any shipped binary (**M2**).
5. **One known dependency vulnerability:** bundled SQLite, RUSTSEC-2026-0459 (**M1**).

**Verdict:** the local read-only MCP is fine for personal use once **H1** and **M6** are fixed. Don't use the systemd unit or the web gateway as they are.

### Baseline (all reproduced locally with the pinned Rust 1.100.0)

| Check | Result |
|---|---|
| `cargo fmt --all --check` | ✅ pass |
| `cargo check/test --locked --workspace --all-targets` | ✅ 498 tests, 0 failed, 0 ignored |
| `cargo clippy --all-targets -D warnings` | ✅ 0 warnings |
| Release packaging tests (`packaging/release`) | ✅ 13 pass |
| Android crate tests / clippy | ✅ 5 pass / clean |
| Android crate `cargo fmt --check` | ❌ **fails** (CI doesn't check it) |
| `cargo audit` (workspace) | ❌ 1 vulnerability, 2 unmaintained crates |
| `cargo audit` (Android) | ✅ clean |

### Did the previous audit's fixes hold?
Yes. The release packaging CI job, the tar member validation (`safe_name`, symlink restrictions), the Android explicit-root requirement and the pinned-toolchain CI all work as intended. Gap: the Android workflow still doesn't run `fmt` or `clippy`.

---

## 2. Findings

Severity is ranked for **personal use**. "Verified" means I reproduced the problem by running it, not just by reading the code.

### High

#### H1 — The secret-file filter misses most real credentials (verified)
`crates/yesko-mcp/src/read_capabilities.rs:25` (`is_secret_path`) uses a short denylist: `.env*`, `auth.json`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*secret*`, `*credentials*`.

**Reproduction:** I made a fake home directory containing common credential files and ran the real binary with `--root <home>`, one `read_file` per file:

| Readable ❌ | Blocked ✅ |
|---|---|
| `.ssh/id_ecdsa` (private key), `.ssh/config`, `.aws/config`, `.config/gh/hosts.yml`, `.docker/config.json`, `.kube/config`, `.netrc`, `.npmrc`, `.pypirc`, `.bash_history`, `.pgpass`, `.envrc`, `.gnupg/*`, `token.txt` | `.ssh/id_rsa`, `.aws/credentials`, `.git-credentials`, `.codex/auth.json`, `.env` |

**Why it matters for you:** a prompt-injected agent ("read ~/.kube/config and summarise it") can pull these into a model conversation. The Android server (`android/yesko-mcp/src/main.rs:69`) has **no filter at all**.

**Fix:**
- Deny whole sensitive directories (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.config/gh`, `.password-store`, `.local/share/keyrings`).
- Deny well-known files (`.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `*_history`, `.envrc`, `id_*` without `.pub`, `*.p12`, `*.pfx`, `*.kdbx`).
- Refuse `--root` equal to `$HOME` or `/` unless an explicit flag such as `--allow-home` is given.
- Share one filter between the desktop and Android servers.
- Add a regression test using the table above.

#### H2 — The systemd unit is non-functional and over-broad (verified)
`packaging/systemd/yesko-mcp.service` runs `yesko-mcp --root %h` as a service.

- `yesko-mcp` is a **stdio** server. Under systemd its stdin is `/dev/null`, so it reads end-of-input and **exits with code 0 straight away** (verified: `yesko-mcp --root /tmp </dev/null` exits 0). `Restart=on-failure` never fires, so the unit does nothing.
- If it were ever adapted to stay running, it would expose all of `$HOME` (see H1).
- `After=default.target` combined with `WantedBy=default.target` is an ordering anti-pattern.

**Fix:** delete the unit. MCP clients launch stdio servers themselves. If a long-running service is wanted, it should be `yesko-web` with its own unit and a narrow root.

#### H3 — The remote web gateway can't be used day to day
`crates/yesko-auth/src/grants.rs:16` (`ACCESS_TTL = 300`), `remote_oauth.rs:530` (`exchange_code_access_only`, no refresh), and `remote_http.rs:44` (`MAX_SESSION_SECONDS = 300`).

Every 5 minutes the client loses access, and re-authorising needs you at a terminal running `yesko-web pending` / `decide`. That's safe, but in practice nobody will use it.

**Fix (for personal use):** issue **rotating** refresh tokens with reuse detection. The family tracking in `grants.rs` already supports revoking a whole family. Alternatively, make the access-token lifetime configurable (for example 8–24 h) for the single-owner setup. Keep owner consent for the first authorisation only.

### Medium

#### M1 — Vulnerable bundled SQLite (verified with `cargo audit`)
`libsqlite3-sys 0.30.1` comes in via `rusqlite 0.32` (`Cargo.toml`, `yesko-state`) and is affected by **RUSTSEC-2026-0459** (CVE-2026-119375, CVSS 6.8). It is compiled into `yesko-mcp` even though the code that uses it can't be reached (see M2).

**Fix:** upgrade `rusqlite` to a version that pulls in `libsqlite3-sys >= 0.39`, or drop the `yesko-state` dependency from `yesko-mcp` until it's used. Also add `cargo audit` (or `cargo deny`) to CI.

Two more advisories: `chrono` and `chrono-tz` are flagged **unmaintained** (RUSTSEC-2026-0543 and 0555). Keep an eye on them, and consider the `jiff` crate when convenient.

#### M2 — About two-thirds of the source can't be reached from any shipped binary
The binaries are `Yesko`, `yesko-mcp`, `yesko-web` and the worker binaries. Together they reach about 12k of 35.3k source lines (about 14.8k more lines are tests). Code that can't be reached includes:
- the `yesko-auth` modules `privileged/*`, `local_api`, `remote`, `safety` and `config`;
- the `yesko-mcp` modules `authorized` (command execution plus SQLite), `compact`, `compact_cli` and `omni_legacy*`;
- almost all of `yesko-state`, `yesko-integrations` (except `codex_usage`) and most of `yesko-platform` and `yesko-cli`.

Only `yesko-mcp` depends on other crates.

**Cost:** you pay for compile time, dependencies (see M1), audit time and confusion over what is real, while the dead code earns nothing.

**Fix:** feature-gate the dormant modules (for example `features = ["authorized-host", "omni-legacy"]`, off by default), or move them to an `experimental/` crate. Delete whatever no longer has a plan.

#### M3 — The Android server is behind the desktop one
In `android/yesko-mcp/src/main.rs`:
- No secret filter (H1).
- `allowed_path` canonicalises, then `File::open(resolved)` opens **by path** (`:140`). That leaves a window to swap in a symlink, and there is no `O_NOFOLLOW`.
- Opening a **FIFO blocks forever** (`open` happens before the `is_file` check, without `O_NONBLOCK`). A `mkfifo` in the root hangs the server.
- The code isn't rustfmt-formatted, and CI doesn't run `fmt` or `clippy` on it.

**Fix:** open with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and check `fstat` on the descriptor. Reuse the desktop filter. Add `fmt` and `clippy` steps to `.github/workflows/android-mcp.yml`.

#### M4 — `codex_usage` starts a credentialed subprocess with a weak executable lookup
`crates/yesko-integrations/src/codex_usage.rs:190-272`:
- `find_executable` accepts **relative `PATH` entries** and resolves them against the current directory. The current directory is often the workspace root, so if `.` or an empty entry is in `PATH`, a file named `codex` in the workspace gets executed.
- The `ETXTBSY` retry loop (`:258`) has **no deadline**.
- Every call starts `codex app-server` with your ChatGPT session, and the tool is also exposed to remote OAuth clients.

**Fix:** skip non-absolute `PATH` entries, add the deadline check, and consider leaving `codex_usage` out of the remote capability set by default.

#### M5 — Four separate MCP JSON-RPC implementations drifting apart
`dispatch.rs` (stdio), `remote_host.rs` (HTTP), `android/main.rs` and the `yesko-contract` envelope checks each re-implement the initialize handshake, request IDs and errors. They already differ:
- `serverInfo.name` is "Universal Developer" in one and "Yesko remote read-only" in another.
- The listing kind is `"dir"` on desktop and `"directory"` on Android.
- The `clientInfo` checks differ.

**Fix:** extract one transport-independent `mcp_core` (state machine plus envelope validation) and have each transport call it.

#### M6 — Root silently defaults to the current directory
`yesko-mcp` with no arguments (`bin/yesko-mcp.rs:21`) and `Yesko mcp` (`bin/yesko.rs:84`) both serve the **current directory**. The Codex launcher deliberately refuses to do this, so the behaviour is inconsistent. Starting it from `~` exposes your whole home directory (see H1).

**Fix:** require `--root` or `YESKO_MCP_ROOT` everywhere, and refuse `$HOME` and `/`.

### Low

| ID | Location | Issue | Fix |
|---|---|---|---|
| L1 | `dispatch.rs:326` | A panic in a tool handler isn't caught. It poisons the `RwLock` gate, the worker pool dies quietly, and the server stays up but never answers (up to 16 requests, then "Server busy"). | `catch_unwind` around the handler, returning `ToolFailure::Backend`; or exit the process. |
| L2 | `remote_http.rs:498` | Any `accept()` error (`EMFILE`, `ECONNABORTED`) stops `yesko-web serve`. | Log it, back off and continue on transient errors. |
| L3 | `native_dashboard.rs:224,307` | The status probe compares the raw `YESKO_MCP_ROOT` with the server's *canonical* root, so a symlinked root or a trailing slash shows "not verified". A relative root always fails. | Canonicalise before comparing. |
| L4 | `read_capabilities.rs:59` | `is_secret_path` checks the **whole** path, root included, so a root under `…/secrets-manager/` or `…/credentials-app/` blocks every file. | Check only the part of the path below the root. |
| L5 | `server.rs:15`, `.mcp.json` | `ServerConfig.read_only` and `state_dir` are ignored. The `YESKO_MCP_PROFILE` environment variable is set in the plugin manifests but never read. Misleading. | Remove them, or make them do something. |
| L6 | `dispatch.rs:452` | `serverInfo` says "Universal Developer" `0.3.0`, but the crate is `yesko` `0.1.0`. | Use `env!("CARGO_PKG_VERSION")` and one name. |
| L7 | `http_pilot.rs:524`, `remote_http.rs:38`, `grants.rs:13`, `jobs/mod.rs`, `command.rs` | `#[path]` modules nest files in ways the directory layout doesn't show. | Use a normal `mod` layout. |
| L8 | `private_paths.rs` vs `grants_store.rs` | Two separate private-file implementations. One uses `getuid` and the other `geteuid`. | Use one module. |
| L9 | `packaging/opencode/src/index.ts:97` | The binary fallback tries `process.cwd()/target/{release,debug}/yesko-mcp`, which means running a binary from whatever repository OpenCode was opened in. | Drop the cwd candidates, or require `runtime.json`. |
| L10 | `file_identity.rs:572` | 256 KiB stack buffer per read (`[0u8; TEXT_BYTES]`). Safe with the default 2 MiB stacks, but fragile. | Use a heap `Vec`. |
| L11 | `dispatch.rs:480` | Sending more than 16 requests at once gets "Server busy" (seen during testing). That's by design but not documented. | Document it in the README. |

### Info (deprioritised for personal use)
- **Consent requests look identical** (`remote_oauth.rs:264`). `yesko-web pending` shows only fixed fields (client, redirect, scope), so if two flows are pending at once you can't tell which is yours. It's harmless when only you can reach the endpoint. If you ever expose it more widely, show the creation time and a short confirmation code that also appears in the browser.
- `exchange_refresh` (`grants.rs:558`) returns the **same** refresh token instead of rotating it. It isn't used today, but fix it before you use it for H3.

---

## 3. What is done well
- **Race-checked file reads** (`file_identity.rs`): the file is pinned with `O_PATH|O_NOFOLLOW`, re-checked through `/proc/self/fd`, and compared before and after reading. This is rare and good.
- Bounded everything: frame size, request body, headers, directory scans, cursors, caches and timeouts.
- OAuth: PKCE S256 only, exact redirect matching, codes stored as hashes, constant-time compares, no dynamic registration, private state checked for owner and mode bits, and no hardlink tricks.
- Errors never echo raw input or backend messages.
- CI pins its actions to commit SHAs and uses a pinned toolchain with `--locked`.

---

## 4. Remediation plan

**Quick wins (under 1 day):**
1. H1: extend the secret filter, refuse `$HOME` and `/` as root, add a regression test.
2. M6: require an explicit root.
3. H2: delete the systemd unit.
4. M1: upgrade `rusqlite`, add `cargo audit` to CI.
5. M3: run `cargo fmt` on Android, add `fmt` and `clippy` to its workflow, open files with `O_NOFOLLOW|O_NONBLOCK`.
6. M4: absolute-only `PATH` lookup and a deadline on the retry loop.
7. L3 and L4.

**Short term (1–3 days):**
1. H3: rotating refresh tokens or a configurable token lifetime.
2. L1, L2 and L5–L11.

**Structural (1–2 weeks):**
1. M2: feature-gate or remove dormant crates and modules.
2. M5: one shared MCP core used by all transports.
