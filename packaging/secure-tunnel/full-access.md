# Full Web tools over a private Secure MCP Tunnel

This Linux/systemd option exposes an explicitly selected set of up to 36
Yesko tools to the owner's private ChatGPT workspace. It is different
from the [restricted user-service stdio profile](README.md). It needs
root-reviewed provisioning and a dedicated non-login OS account. Start
with a separate, narrow, owner-controlled workspace. Do not use this
option for a shared or public workspace.

```text
ChatGPT private workspace → OpenAI Secure MCP Tunnel
  → tunnel-client-runtime (yesko-tunnel UID; systemd credential)
  → keyless Yesko stdio shim (same dedicated UID, clean environment)
  → /run/yesko-secure-tunnel/owner/mcp.sock (desktop UID:yesko-tunnel GID, 0660)
  → Yesko Web worker (desktop's systemd user manager; ordinary desktop UID)
```

Each native endpoint checks the other's expected kernel peer UID and GID
before relaying any MCP bytes. The worker never accepts TCP connections
or uses the runtime key. Local
Yesko MCP and Tailscale Web OAuth retain their existing entry points,
settings and authorization. Neither the generator nor any verification
below starts or stops Universal Developer.

**Enabling command tools grants owner-equivalent shell access, not an OS
sandbox.** The selected workspace and policy constrain typed tools and
the command starting directory, not the filesystem syscalls of a program
running as the desktop user. Commands can access other desktop-user
files and services, even outside the workspace. Only explicitly select
these capabilities for the trusted owner. The worker and its commands
start under the normal non-root desktop account, with no granted
capabilities. The full worker is an ordinary user-manager service, not a
system-service filesystem sandbox. Unlike the previous full system worker,
it does not depend on system-service mount restrictions such as
`ProtectSystem`, `ProtectProc` or `InaccessiblePaths`. Ordinary Linux
file permissions and typed path protections still apply. The distinct
tunnel supervisor and shim remain hardened with no-new-privileges.
The key is kept separately by the root service manager, not passed to
ordinary worker processes or subprocesses. Keep the two accounts out
of each other's groups and never grant the tunnel account sudo,
interactive login or other OS permissions. The desktop owner controls
the socket endpoint; its provisioned directory and kernel peer checks
exclude other UIDs, not other processes running as the same desktop UID.
This is
credential separation for **unprivileged** processes, not isolation from
OS-authorized root access. Root can access or alter host secrets,
including the supervisor credential. Never test with a live key.

## Optional whole-filesystem scope

Keep the narrow workspace unless you explicitly need a wider scope. Only
the isolated, root-provisioned worker supports a literal `"root": "/"`
in its approved profile; this does not enable the mode for the restricted
user-service canary. It does not change Local MCP or Tailscale.
The path `/` starts tools at the filesystem root **as the desktop
user**, not as the root user. Normal OS permissions and Yesko's protected
internal and system paths still apply to its guarded file and search
tools. A refusal from the OS or policy is not a prompt for a password.

With this opt-in, use an existing canonical 0700 state directory owned
by the desktop user inside their real home under the reserved
`.yesko-web-private` path. For example, for an account whose real home is
`/home/desktop-owner`, review this profile before provisioning it:

```json
{
  "root": "/",
  "state_dir": "/home/desktop-owner/.yesko-web-private/secure-root",
  "capabilities": ["list_files"]
}
```

Still choose `allowedDirectories` and `blockedCommands` explicitly.
For command and search starting directories, prefer specific necessary
locations; use `["/"]` only if you intentionally want that breadth.
Adding the path never offers more tools by itself. The allowlist, worker UID,
and unprivileged credential separation stay the same. The dedicated worker
accepts one supervisor peer and allows up to four in-flight requests
within the existing tool conflict rules.

## OS authorization, not Yesko approval

The explicitly provisioned full worker starts as the desktop user with
`NoNewPrivileges=no`. That is not an elevation or an authorization
grant. Existing workspace policy still applies before launch. If a
permitted program requests administrative authority, the OS alone decides
whether to deny, use an existing authorization, or show its own prompt.
Yesko does not change OS policy, save or supply an approval, create a root
service, or add a TUI confirmation step. Tailscale pairing and consent
remain separate.

A graphical polkit prompt depends on the caller's real session and the
desktop's registered authentication agent, not just matching the owner's
UID or having a Wayland display. The full worker is socket-activated by
the desktop's systemd user manager instead of PID 1's system manager.
This gives ordinary commands the user-manager context; Linux logind can
associate that context with the owner's display even if
`loginctl show-session self` has no session to show. Polkit may find the
owner's graphical session through logind's owner-UID/display lookup.
Actual agent availability and effective OS policy still decide the
outcome. Do not assume unrestricted desktop root parity or a GUI prompt
merely from this change. The
[polkit manual](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html)
describes how `--disable-internal-agent` disables pkexec's internal
text prompt; it does not force a graphical prompt or a fresh password
challenge. If your workflow requires a fresh challenge, do not rely on
the remote route unless it is verified for the exact OS action and active
session. A UID-0 result by itself is not proof a fresh prompt appeared.

Review the exact program and arguments separately, then approve only
the expected trusted local OS dialog. Never enter a password in
ChatGPT, Yesko, or any tool input. Never approve a generic root shell,
an unreviewed script, or a program that would expose credentials to the
remote tool result. If the dialog is missing, unexpected, denied or
cancelled, stop. Do not retry automatically or switch to a text prompt
or another login path. A timeout or interrupted response may leave
partial effects; inspect the intended state before any new attempt.

## Provision the distinct identity and files

Use the released, verified binaries; do not copy an unverified executable
into a root-controlled service path. This guide lists manual operator
actions, not a script that runs system changes automatically.

For an existing full system-worker deployment, preserve a reviewed
root-controlled backup of its matching binaries, units, profile and
client configuration before migration. Keep its key in its existing
secure root-only storage. The old **system** worker and socket are
separate from the new **user** worker and socket, even though their unit
names match. During cutover, stop and retire only the old dedicated
Yesko system supervisor, system socket and system worker; confirm the
old activation route and tunnel client cannot run in parallel with the
new route. The old system socket and worker must be inactive and not
enabled. Preserve the old reviewed files for rollback. Do not touch
UD, Local or Tailscale units or keys.

1. In the operating system, verify that **`yesko-tunnel`** is available as
   a new dedicated username and group, or already belongs solely to this
   deployment. Create it as a system account, primary group
   `yesko-tunnel`, no supplementary groups, no active password, home
   `/nonexistent`, shell `/usr/bin/nologin` (use the verified host path),
   and no home directory. Do not change unrelated accounts with that name.
   The desktop account must not be a member of this group. The renderer
   checks the account and group without reading password contents.
2. Prepare an owner-owned 0700 workspace and a distinct 0700 private state
   directory, each existing at a canonical absolute path with trusted,
   nonsymlink ancestors. For the optional `/` profile, use the
   reserved state path described above. Keep separate owner-only 0600
   input files for the approved config and policy; keep them outside a
   narrow workspace. Start with a harmless file and only the following tool:

   ```json
   {
     "root": "/absolute/path/to/yesko-workspace",
     "state_dir": "/absolute/private/path/to/yesko-full-state",
     "capabilities": ["list_files"]
   }
   ```

   Review the Web tool catalog before adding capabilities. Create the
   explicit 0600 input workspace policy even for the file-only canary.
   Restrict `allowedDirectories` to one or more
   existing canonical directories inside the workspace. Set an explicit
   `blockedCommands` array and preserve any applicable existing command
   restrictions. This is not a sandbox. This read-only canary example
   keeps direct admin launchers blocked:

   ```json
   {
     "allowedDirectories": ["/absolute/path/to/yesko-workspace"],
     "blockedCommands": ["sudo", "su", "pkexec", "doas"]
   }
   ```

3. As the unprivileged desktop owner, render a fresh plan. Supply the
   dedicated test tunnel ID, not any API secret:

   ```bash
   python3 -B packaging/secure-tunnel/full_plan.py \
     --tunnel-id '<dedicated tunnel ID>' \
     --web-config /absolute/private/path/to/worker-profile.json \
     --workspace-policy /absolute/private/path/to/workspace-policy.json \
     --output /absolute/path/to/new-reviewed-plan
   ```

   This stages **nine files** in a mode 0700 directory. It changes no
   system config and accepts no key. Optional `--desktop-session` pins
   the active Wayland and, if present, Hyprland session names in the
   worker only. It does not copy cookies, provider keys or bus addresses
   or override polkit's session lookup. Omit it for the file canary.
   Regenerate after session names change.
4. After review, install only the following separately scoped files:

   | From | Destination | Owner / mode |
   | --- | --- | --- |
   | Verified native release | `/usr/local/libexec/yesko-secure-tunnel/{Yesko,yesko-native-worker,yesko-search-worker,yesko-image-worker}` | root:root 0755 |
   | Verified official runtime binary | `/usr/local/libexec/yesko-secure-tunnel/tunnel-client-runtime` | root:root 0755 |
   | Staged `client.yaml` | `/etc/yesko-secure-tunnel/client.yaml` | root:root 0644 |
   | Staged `profile.json` and `workspace-policy.json` | `/etc/yesko-secure-worker/` (same names) | root:desktop-primary-group 0640 |
   | Staged `transport.json` | `/etc/yesko-secure-worker/transport.json` | root:root 0644 |
   | Staged `yesko-secure-tunnel.conf` | `/etc/tmpfiles.d/yesko-secure-tunnel.conf` | root:root 0644 |
   | Staged `yesko-secure-tunnel.service` and `yesko-secure-resume.service` (system manager) | `/etc/systemd/system/` (same names) | root:root 0644 |
   | Staged `yesko-secure-tunnel.socket` and `yesko-secure-worker.service` | `/etc/systemd/user/` (same names) | root:root 0644 |
   | New dedicated runtime key | `/etc/yesko-secure-tunnel/runtime-api-key` | root:root 0400 |

   All executable/config directories and ancestors must be real
   root-owned directories with no nonroot write permission. Use a
   root-owned 0755 `/etc/yesko-secure-worker` directory; the two 0640 files
   inside are read-only to the non-root worker and its ordinary commands.
   The registry worker binaries must be from the same verified Yesko release, with
   the expected exact filenames. Verify checksums before placing them.
   Refuse conflicting files rather than overwrite another installation.
   A root operator must review a private root-owned snapshot of the units
   before installing or loading them; never execute a system unit directly
   from an owner-writable staging directory or follow links during transfer.

   The root-owned `transport.json` pins version 1 and exact numeric
   `owner_uid`, `owner_gid`, `supervisor_uid` and `supervisor_gid`.
   The native worker and shim use those identities; the tunnel
   configuration does not provide caller-selected peers. The socket and
   worker user units are restricted to the intended owner's manager.
   They do not run as root.

   The root-installed non-recursive tmpfiles declarations provision the
   volatile runtime directories at boot. Before initial startup, the
   root operator creates just these reviewed directories from the staged
   declarations, refusing unexpected existing files, aliases or owners:

   | Directory | Owner / mode |
   | --- | --- |
   | `/run/yesko-secure-tunnel` | root:root 0755 |
   | `/run/yesko-secure-tunnel/owner` | desktop UID:supervisor GID 02710 |

   The leaf's setgid bit lets the user-manager-created
   `/run/yesko-secure-tunnel/owner/mcp.sock` inherit the supervisor GID.
   The node must be owned by the desktop UID with mode 0660; the
   supervisor group can traverse the leaf but not list or modify it.
   The owner is not added to the supervisor group, and the user socket
   unit does not set `SocketUser` or `SocketGroup`. Verify actual
   inheritance before proceeding. Do not use the old root-owned system
   listener, a world-accessible or abstract socket. The supervisor's
   `ProtectHome=yes` stays intact, so the connection path is outside
   homes and `/run/user`. Keep the leaf for this socket only, never
   secrets. Do not let a root cleanup process follow user-controlled
   descendants.

   Enter the restricted OpenAI key (Tunnels Read + Use) through a trusted
   root-only local input, never using a secret as command argv or shell
   history. The example units use systemd `LoadCredential` from the
   specified owner-inaccessible file, not an environment variable. Keep
   the source away from tool workspaces and allowlisted actions. The
   desktop worker's ordinary identity and separate supervisor credential
   ownership keep the key out of reach of unprivileged processes. Typed
   file and search tools also exclude worker, supervisor and runtime
   paths. Do not assume
   that this isolates them from OS-authorized root access. A root
   operator can adapt to encrypted systemd credentials after reviewing
   the unit adjustments and validating equivalent access separation.
5. As root, enable the reviewed supervisor and sleep integration without
   starting either unit (complete the cutover checks below before starting the
   supervisor or rebooting):
   `systemctl --system enable yesko-secure-tunnel.service yesko-secure-resume.service`.
   This creates the `multi-user.target.wants` supervisor boot link and the
   `sleep.target.wants` resume link. Don't use `--now` or manually start sleep
   targets. The oneshot has no resident process. When the sleep
   transaction releases it, the unit queues a restart only of an already
   active system supervisor. PID 1 keeps any conflicting stop job, and
   the action skips shutdown. Canceled sleep can also release the unit.
   It does not restart a stopped tunnel, the user worker, or other tools.
6. Run the metadata-only preflight as the desktop owner. It checks the
   nine installed files plus boot and sleep activation links against the staged plan,
   verifies the root-pinned identities and owned file modes, and checks that the desktop user
   cannot read the key source. It does
   **not** open, hash or display the key:

   ```bash
   python3 -B packaging/secure-tunnel/full_preflight.py \
     --plan /absolute/path/to/new-reviewed-plan
   ```

## Test in order, and cut over only this tunnel

1. Load the reviewed supervisor on the system manager and the socket and
   worker on the desktop user's manager. Start **only**
   `yesko-secure-tunnel.socket` using the owner's `systemctl --user`,
   from the actual owner's desktop. The worker is socket activated by
   that user manager, with the exact `yesko-secure-mcp` activation
   descriptor. No login session or linger setting is created or changed
   for this purpose. If the owner manager is unavailable, the route
   must fail closed; there is no system-worker fallback.
   With the supervisor stopped, use the authenticated shim from the actual
   dedicated UID/GID under `no_new_privs` to perform a local initialization,
   tool-list and fixture-root `list_files` check. Test that direct access
   from the desktop or unrelated UID is rejected before any MCP reply,
   including a desktop self-connection that may pass filesystem access.
   No API key or network is needed for this gate. Verify the socket's
   desktop ownership, supervisor group, mode 0660 and exact provisioned
   directory. Both endpoints check their expected kernel peer identities,
   not merely the filesystem node owner/group.
   Qualify control-plane credential isolation with **synthetic** data in a
   separate approved fixture. Never attempt to read a live key in a tool
   call. `full_preflight.py --check-socket` checks the user-manager socket
   admission prerequisites and retirement of the old system worker and
   socket without invoking the worker's tools. The
   [native smoke driver](full_native_smoke.py) is for an approved disposable
   fixture, not an installed live user's workspace. Each role requires
   `--fixture-only` and its `--supervisor-uid N` and
   `--supervisor-gid N` must match the root transport pin:

   - `deny`: a distinct non-root fixture UID with the dedicated
     primary supervisor group and `no_new_privs`.
   - `owner-deny`: the exact desktop fixture owner UID/GID. This
     verifies a self-connection is refused before MCP data.
   - `allow`: the dedicated supervisor UID/GID with
     `no_new_privs` and `--yesko` pointing to the verified packaged
     native binary.

   Run both denial probes on an idle fixture before the allow probe.
   Filesystem permission denial alone does not prove peer rejection,
   and a busy socket can also reject a connection. The fixture must not
   have a polling supervisor or concurrent clients. The helper expects
   the exact documented synthetic marker and cannot provision accounts
   or start services. The optional `--program-tools` allow probe also
   requires `--desktop-uid N`,
   `--desktop-gid N`, and `--synthetic-boundary ABSOLUTE_PATH`. Supply
   the distinct non-root desktop fixture IDs and only an empty synthetic
   placeholder, never a key. This checks ordinary command identity,
   its user-manager cgroup, background job behavior and non-root access
   boundaries, not a graphical prompt.
2. For real ChatGPT validation, use a different canary tunnel ID while
   an old one is running. If you intentionally reuse the same ID after
   local verification, stop only that ID's temporary Yesko client before
   starting the dedicated system supervisor. Do not stop or change UD,
   Tailscale Funnel or the native Local/HTTP Yesko service. One active
   tunnel client only per tunnel ID.
3. Start `yesko-secure-tunnel.service` on the system manager. Check the
   supervisor's loopback `/readyz` locally using the administrator-only
   health URL file `/run/yesko-secure-supervisor/health-url` (directory
   0700, dedicated supervisor-owned). Do not expose or proxy the health
   service. Readiness and successful control-plane polling are separate
   checks; neither verifies the ChatGPT tool path end to end. See
   [the recovery checks below](#diagnose-and-recover-an-unavailable-secure-route).
   Run `full_preflight.py --check-runtime` as the desktop user to confirm
   both live process identities, independent manager placements, logind
   owner-UID association, desktop-owner peer denial and metadata-level
   credential separation. An active system supervisor does not imply the
   user socket is active or ChatGPT can call tools. These checks alone
   do not prove a ChatGPT call worked.
4. In ChatGPT Plugins, use the dedicated tunnel ID with
   **Authentication: No authentication**. This means no additional
   app OAuth; the private tunnel still controls workspace access and does
   not authorize OS administration. Confirm the connection is private
   to the intended workspace. List only the canary tools and
   invoke `list_files` on the harmless marker. If verified, independently
   review each requested capability and expand the owner allowlist.
   Restart only the dedicated worker via the owner's user manager for an
   intentional profile change; verify the catalog again. Run `Yesko`
   in an interactive
   terminal. For a verified isolated worker, it discovers the approved
   activity directory from the root-provisioned profile and reads only
   the worker's bounded activity receipt. `Yesko tui --secure-state-dir
   ABSOLUTE_DIRECTORY` overrides discovery. Missing or invalid activity
   stays unknown. This is not a public reachability probe.

5. If the owner wants native OS prompts from the full worker, qualify
   them separately on the actual desktop before relying on them. Confirm
   the ordinary worker stays non-root with no granted capabilities and
   that the supervisor still has no-new-privileges. Verify that
   `sd_pid_get_owner_uid` identifies the actual worker PID as belonging
   to the desktop owner's user manager and confirm ordinary commands
   inherit that context. This is a logind association check, not
   authentication. Only in an approved
   disposable test with an active trusted graphical session, where the
   explicit tool selection and command policy already allow it, the
   exact read-only check is
   `/usr/bin/pkexec --disable-internal-agent /usr/bin/id -u`.
   Observe the OS dialog locally; dismiss one request and verify no
   confirmed UID-0 result or automatic retry. Qualify an approved attempt
   separately. If a fresh challenge is required on each request, verify
   the effective OS policy and repeated behavior; do not proceed if
   authorization was implicit, appeared cached, or was not observed.
   Never inspect a real credential or attempt a privileged write as a
   smoke check.

## Diagnose and recover an unavailable Secure route

- **Local process state:** The Secure dashboard's supervisor and socket
  observations come from systemd. A running supervisor and listening owner
  socket do not establish a remote connection. The owner worker starts on
  demand, so an inactive worker can be normal when the socket is listening.
- **Loopback readiness:** Check the documented `/readyz` only from the owner
  machine with appropriate administrative access. It is the local runtime's
  readiness report, not a ChatGPT tool call. Do not publish its URL or
  response body.
- **Recent poll timeout:** A timeout attributed to the current supervisor
  invocation reports that one poll timed out at that time. It is not proof
  that the route is currently offline. This diagnostic has no matching
  success marker: no warning, an expired warning, or a new invocation
  leaves remote connectivity unverified.

From an independent local terminal, inspect only the status fields needed
to distinguish the supervisor from the user socket and worker:

```sh
systemctl --system show yesko-secure-tunnel.service \
  --property=ActiveState,SubState,MainPID,InvocationID,Result,NRestarts
systemctl --user show yesko-secure-tunnel.socket yesko-secure-worker.service \
  --property=Id,ActiveState,SubState
```

The dashboard's **R** restarts **Local**; it does not reconnect Secure.
If the system supervisor is already active, the route remains unavailable,
and the administrator accepts interrupting in-flight Secure requests, make
one explicit recovery attempt from that terminal:

```sh
sudo systemctl try-restart yesko-secure-tunnel.service
```

An inactive supervisor is deliberately left stopped by the sleep hook and
`try-restart`; an enabled supervisor starts at the next boot. To opt out of
that boot behavior, an administrator can stop and disable the supervisor.
Do not repeat the
command automatically if its result is uncertain. A request interrupted
during restart may already have taken effect; do not replay it. Recheck
the selected systemd fields for a running supervisor with a fresh
`InvocationID`, then check local readiness. When authorized, verify the
same private ChatGPT connector by listing its canary tools and making a
single already-allowed read of its dedicated harmless marker. Do not use
real user files or an app action as a test. Do not print or share keys,
the health URL, or raw journals. Leave Local, Public/Tailscale and UD
unchanged.

The generated unit has `Restart=on-failure` with a five-second delay:
it can recover from a failed process exit, not from a clean exit or a live
runtime that stops making progress. The official tunnel client's internal
retry behavior is outside this repository. Do not add automatic restarts
based on one timeout, a stale activity timestamp, or an idle stream.
Automatic recovery would need a trustworthy current failure signal and
independent confirmation that it is safe to interrupt the route.

## Desktop capability expansion

The existing 24- and 31-name profiles remain valid, unchanged explicit
selections. A compiled catalog update is not approval to add tools. Follow
the [desktop scope and migration](../docs/yesko-desktop-controls.md) guide
before adding any of `desktop_click`, `desktop_drag` or `desktop_keyboard`.
The native smoke driver defaults to the exact legacy 24-tool catalog. Its
fixture-only `--expanded-desktop-catalog` expects 31 names as before;
`--desktop-input-catalog` expects a disposable profile explicitly configured
with all 34 existing names. `--private-app-catalog` expects all 36 names,
including the explicitly enabled `Blender` and `Messenger` groups. Adding
one requires a separately root-provisioned adapter configuration. Existing
worker selections, legacy same-owner stdio and Public OAuth grants do not
expand. Catalog discovery does not start app providers, send input or prove
GUI effects.

## Updating only sleep recovery

For an existing matching installation, stage and review the new resume unit
and the nine-file plan; reuse the verified existing credentials, pins, and
binaries. Install and enable only the new system unit, then rerun preflight
and verify that ChatGPT can still call a benign tool. This neither restarts
the running supervisor immediately nor suspends the device. To confirm
real-world recovery after the owner's next normal wake, check for a new
supervisor PID and a successful ChatGPT tool call; local readiness alone
does not verify upstream polling.

## Rollback

For just the sleep integration, disable `yesko-secure-resume.service`
without `--now`, remove only that verified unit, and reload the system
manager. Restore the prior reviewed plan and use its matching preflight.
For a full rollback, disable the same resume unit, stop the dedicated
system supervisor, then stop the dedicated
user-manager socket and worker. Do not stop unrelated units. Remove or
retire only verified dedicated staged files and never recursively remove
the owner-writable runtime leaf as root. For a migration rollback,
restore the previously reviewed matching binaries, client configuration
and old system socket/worker units as a coherent set, with the new user
route stopped before restarting any old tunnel client.
If desired, disconnect only this plugin and revoke its own runtime key.
Keep the staging artifacts and approved owner state for review. Do not
remove or modify the existing Universal Developer connector, Local
engine, Tailscale OAuth configuration, or unrelated units. If restoring a
previous test path for the same ID, confirm the system client stopped
first. A successful offline test or active unit alone is never a claim
that the production ChatGPT plugin is connected.
