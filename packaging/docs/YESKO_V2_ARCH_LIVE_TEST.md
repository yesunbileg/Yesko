# Yesko V2 — independent real-device validation

**Date:** 2026-12-26–27 (UTC+8)
**Target:** Arch Linux, Hyprland/Wayland, Caelestia; Intel i5-13450HX (16 logical CPUs), 15,667 MiB RAM, RTX 4050 Laptop GPU.
**Scope:** validate the V2 consolidation on the actual owner machine without initially replacing production; then perform separately owner-authorized Secure and Local/Web cutovers. No CI, no feature expansion, no credential reads.

## 1. Revisions and provenance

| Role | Commit | Release executables |
|---|---|---:|
| Comparison baseline | `d0b95f9988218bcc85400f248f3871c6fd35cd5a` | 8 |
| Initial V2 | `af3d29b737b2bb43764e1cbf46088fa1521e6330` | 1 |
| Final V2 / deployed | `57ea536fe26e67964dc51f92b384774f3dc3d9a1` | 1 |

All three release builds independently completed on Arch, using Rust/Cargo 1.100.1, locked offline dependencies, separate clean targets, and two build jobs. The first attempt to reuse an older target failed with a missing symbol despite the source containing it; a clean build succeeded. No stale binary was used for comparison. Production initially remained on `bb6faec`; the comparison baseline is **d0b95f9**, not bb6faec.

Final tested single executable SHA-256:
```
e3a145c8dc96ce3a8d68f782ea0fb5d05dd23e09d88bf2e6b93c18b77f7c61cb
```

The owner-installed Secure and Native release executable hashes matched these independently tested bytes. The final Native schema-3 archive was assembled from the exact previously verified release executable and the clean 57ea536 source snapshot; manifest, archive inventory and executable hashes were verified through the managed release verifier. That avoided a redundant rebuild while an unrelated build was active.

## 2. Paired Local protocol benchmark

Method: independent release processes; 15 rotated samples per variant, 100 sequential `tools/list` calls per sample. Fresh initialization, median first call, median of the remaining calls, child peak RSS, and cumulative user+system CPU were recorded. Temporary roots and no real desktop operations. This measures **Local stdio catalog overhead**, not arbitrary tool latency, idle daemon, or internet/Secure Tunnel time.

### d0b95f9 vs 57ea536

| Median metric | Baseline native | V2 native compatibility | V2 grouped | Grouped change vs baseline |
|---|---:|---:|---:|---:|
| Initialization, ms | 3.341870 | 3.498209 | 3.561319 | +6.6% |
| First list, ms | 0.779045 | 0.622543 | 0.714129 | −8.3% |
| Warm list, ms | 0.584852 | 0.232803 | 0.243768 | −58.3% |
| CPU per sample, ms | 63.252 | 24.067 | 24.130 | −61.9% |
| Peak RSS, KiB | 6044 | 7464 | 7480 | +23.8% |
| Catalog JSON bytes | 8221 | 8221 | 6239 | −24.1% |
| Executable bytes (sum) | 36,379,600 | 10,519,560 | 10,519,560 | −71.1% |

Peak RSS is about 5.90 → 7.30 MiB. It increased, while CPU and warm catalog time improved. The startup result is slightly slower in this test. These measurements do not imply equivalent network-side speedups.

### d0b95f9 vs af3d29b (separate paired run)

| Median metric | Baseline native | Initial V2 native | Initial V2 grouped |
|---|---:|---:|---:|
| Initialization, ms | 3.054420 | 3.340740 | 3.272353 |
| First list, ms | 0.712151 | 0.646210 | 0.654473 |
| Warm list, ms | 0.570654 | 0.276788 | 0.279986 |
| CPU, ms | 61.319 | 25.357 | 25.075 |
| Peak RSS, KiB | 6060 | 7456 | 7432 |
| JSON bytes | 8221 | 8221 | 6239 |

## 3. Actual tool inventories and catalog size

The final candidate's opt-in registry-dump test produced these exact canonical JSON sizes. The default native catalog remains compatible; grouped mode is separately opt-in. Route grants are filtered before grouping.

| Registry fixture | Native tools | Grouped tools | Native bytes | Grouped bytes | Reduction |
|---|---:|---:|---:|---:|---:|
| Local | 14 | 4 | 8,221 | 6,239 | 24.1% |
| Full Web | 34 | 8 | 18,508 | 14,257 | 23.0% |
| Full isolated Secure, modules included | 36 | 10 | 19,639 | 15,389 | 21.6% |
| Restricted private stdio fixture | 13 | 5 | 7,127 | 6,448 | 9.5% |

Catalog JSON bytes are not model tokens. The local system did not have a tokenizer available for an independent exact token count. Do not extrapolate the byte percentages to the full conversation or to a particular model's token pricing.

## 4. Independent functional and regression results

| Test | Result |
|---|---|
| Clean release builds | 3/3 PASS |
| Final V2 CLI integration suites (private Web stdio, daemon concurrency, remote HTTP socket/OAuth, TUI) | 21 passed, 0 failed |
| Final V2 daemon unit suite | 119 passed, 0 failed, 2 opt-in tests initially ignored |
| Explicit opt-in catalog dump | 1 passed (one of those ignored tests) |
| Independent restricted private stdio workflows | 55/55 assertions across five version/profile combinations |
| Real Arch desktop read-only operations | 12/12: app list, snapshot, 16×16 screenshot and 32×32 zoom across baseline native, initial V2 grouped and final V2 grouped |

Total independent selected Rust tests: **141 passed, 0 failed; one originally ignored synthetic dispatch benchmark not run**. Upstream reported full-workspace test counts are not represented as independent tests.

Private typed fixture: mkdir, write, read, list, search, edit, move, verify edited content, delete, invalid input rejection, and command denial. Each version/profile passed all eleven checks. An initial fixture failed because it incorrectly attempted to enable the entire 34-tool catalog (including shell/jobs) in restricted private stdio. The restriction correctly rejected that profile. The corrected test used the documented 13 typed capabilities; no grant or production config was weakened. Real full Secure shell/jobs were tested after the owner-authorized deployment.

Concurrency regression coverage includes shared readers and serialized effects, grouped route permission filtering, cancellation before dispatch and during wait, session isolation, live loopback Web OAuth, short-command contention and process-output access during a separate command. The full independent agent/Team feature was out of scope.

## 5. Authenticated deployment smoke checks

After independent comparison, the owner explicitly authorized the Secure V2 replacement, then authorized full Native/Local/Tailscale migration. Grouped mode was enabled on both installed entry points; the routes remain separately scoped. A previous release required separate binaries; the V2 active release contains one actual executable plus compatibility aliases.

| Actual deployment check | Result |
|---|---|
| Native and root-managed Secure binary SHA | exact final tested SHA matched |
| Native + Secure + dedicated Blender services | active |
| Actual ChatGPT Secure connector | 10 grouped tools visible after refresh |
| Grouped shell run | PASS |
| Grouped file operations | write/read/search/edit/move/verify/delete PASS on disposable temporary content; cleanup verified |
| Grouped job | actual background printf, completed output returned with exit 0 |
| Grouped desktop look | actual app list, snapshot, screenshot and zoom PASS after verified session fix |
| Desktop action guard | malformed reference rejected at connector; well-shaped nonexistent reference refused by handler; no real focus/click/drag/keyboard performed |
| Blender | actual authorized scene read PASS on both Local and Secure; no scene changes, dedicated session preserved |
| Messenger | actual catalog listing PASS; disabled account actions unchanged; no Messenger account data accessed |
| Local live daemon socket | 4 grouped tools; apps, Blender scene, Messenger listing PASS |
| Installed V2 TUI | actual PTY rendered and Q exited cleanly |
| Local Web and real public Tailscale Funnel | HTTP 401, reachable and OAuth-protected |
| Authenticated Claude/external-client Tailscale tool call | **NOT VERIFIED** — must refresh the external client and perform a real signed-in call |

Secure grouped cutover required refreshing the ChatGPT connector: immediately after service restart an initial request timed out, and stale legacy tool exposure produced unknown-tool errors after server catalog change. Subsequent real grouped calls succeeded after refresh. This is not a guaranteed reconnect SLA.

### Hyprland root cause and deployment correction

The old Secure user unit explicitly pinned a Hyprland instance that no longer had a live socket. This was the cause of the actual Secure snapshot failure. Under the same active owner session, standalone V2 with no fixed instance signature successfully discovered the sole valid owner socket. The owner authorized removal of only the stale pin in the Secure unit. After restarting only the private route, the actual ChatGPT Secure snapshot, screenshot and zoom succeeded. Native service settings, Wayland authorization, module grants, and the dedicated Blender scene were preserved.

The discovery implementation rejects ambiguity rather than selecting an unknown session; this test proves behavior on the actual single-instance machine. A future multi-instance/restart scenario requires separate validation.

## 6. Cleanup and limits

After full migration, 27 verified unreferenced user-owned old release/build/cache paths were removed (14,563,160,064 allocated bytes, about 13.56 GiB). The old running TUI exited before deleting its obsolete release. Only one current verified Native release remained; the Secure copy is the intentional private root-owned deployment. Shared Cargo dependencies, live state, authentication grants, custom desktop configuration, and Blender/Messenger data were not deleted. Owner-side root backup cleanup was still awaiting privileged confirmation at report time.

**Boundaries:** actual foreground desktop input was not exercised; external Claude Tailscale authenticated access, long soak, real reboot/suspend, and full workload memory/GPU regressions were not independently verified in this report. Peak RSS and latency above refer only to the Local catalog benchmark. No claim of universal performance or production readiness.

**Decision:** retain V2 on this device: genuine improvements in catalog CPU/latency and executable size, opt-in grouping works through actual ChatGPT Secure MCP, with a small benchmark peak-RSS increase. Verify external-client OAuth sessions separately and retain all route-specific controls.

## 7. Post-audit regression fixes (2026-12-27)

Candidate based on `8acf59a`; production was not replaced. Rust-first changes: idle listener waits on poll (200 ms maximum idle stop observation, immediate socket wake); explicit private test fixture modes and bounded peer accept; six read-tool descriptions; TUI Cyrillic rendering, restart navigation, capability counts and compact Tailscale status. Existing global shortcuts, client cap, OAuth TTL/refresh and mutation authorization gate are unchanged.

| Verification | Result |
|---|---|
| Release build, formatting and diff check | PASS |
| Cloud workspace baseline | 628 pass, 68 fail, 2 opt-in ignored |
| Cloud patched workspace | 633 pass, 70 fail, 2 opt-in ignored; all 68 prior failure names unchanged; 2 new socket tests blocked by cloud private-path/socket restrictions |
| Real Arch, same patched daemon unit binary, umask 022 and 077 | 122 pass, 0 fail under each; 2 opt-in ignored by default |
| Real Arch, all 14 other cloud-failing test groups, each umask | 205 pass, 0 fail under each |
| Real Arch opt-in daemon tests | 2/2 pass |
| Distinct workspace tests across cloud + resolved Arch groups | 705 pass, 0 unresolved test failures (703 default + 2 opt-in); not a single-host full-suite run |
| Packaging | 91/91 pass |

Arch executable archives were built in cloud from the exact candidate source, SHA-256 checked after transfer, and run with isolated fixture state; no production service restart. Native build attempt stopped on thermal limit, not a Rust error. Actual listener regression tests passed under both umasks. Synthetic read dispatch: median 327.81 ms sequential (1), 82.99 ms concurrent (4), 8 fixture calls / 5 samples; no real external tunnel latency claim. Existing actual native and secure worker remained active. Live production cutover, external signed-in Claude, reboot/suspend and real desktop input are not established by these tests.
