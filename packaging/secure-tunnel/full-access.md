# Full Web tools over a private Secure MCP Tunnel

This Linux/systemd option exposes an explicitly selected set of up to 24
Yesko Web tools to the owner's private ChatGPT workspace. It is different
from the [restricted user-service stdio profile](README.md). It needs
root-reviewed provisioning and a dedicated non-login OS account. Start
with a separate, narrow, owner-controlled workspace. Do not use this
option for a shared or public workspace.

```text
ChatGPT private workspace → OpenAI Secure MCP Tunnel
  → tunnel-client-runtime (yesko-tunnel UID; systemd credential)
  → keyless Yesko stdio shim (same dedicated UID, clean environment)
  → systemd-owned Unix socket (root:yesko-tunnel, 0660)
  → Yesko Web worker (desktop UID; verifies shim UID/GID on the socket)
```

The worker never accepts TCP connections or uses the runtime key. Local
Yesko MCP and Tailscale Web OAuth retain their existing entry points,
settings and authorization. Neither the generator nor any verification
below starts or stops Universal Developer.

**Enabling command tools grants owner-equivalent shell access, not an OS
sandbox.** The selected workspace and policy constrain typed tools and
the command starting directory, not the filesystem syscalls of a program
running as the desktop user. Commands can access other desktop-user
files and services, even outside the workspace. Only explicitly select
these capabilities for the trusted owner. The tunnel supervisor key is
kept separately with the root service manager and a distinct UID, not
passed to the desktop worker or subprocesses. Keep desktop and supervisor
accounts out of one another's groups and never grant the tunnel account
sudo, interactive login or other OS permissions.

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
Adding the path never offers more tools by itself. The allowlist, worker
UID, and credential isolation stay the same. The dedicated worker
accepts one supervisor peer and allows up to four in-flight requests
within the existing tool conflict rules.

## Admin approval stays on the desktop

The MCP worker stays unprivileged (`NoNewPrivileges=yes`). If an exact,
reviewed provisioning action needs admin rights, run that action yourself
from the local desktop session, using the desktop's trusted graphical
polkit agent. For example, the command form is
`pkexec --disable-internal-agent /absolute/path/to/reviewed-program reviewed-arguments`.
Use the actual verified program and arguments, not a generic shell or a
script from an owner-writable staging directory. See the
[polkit manual](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html)
for the internal-agent flag.

Only approve the expected request in the trusted local OS dialog. If the
graphical agent is unavailable, the prompt is unexpected, or approval
is cancelled or denied, stop. Do not retry through another login path.
Never enter an OS password in ChatGPT, MCP input, or Yesko. This does not
create an approval button in the TUI: its pairing and approval controls
remain for Tailscale OAuth, not the OS or this Secure Tunnel.

## Provision the distinct identity and files

Use the released, verified binaries; do not copy an unverified executable
into a root-controlled service path. This guide lists manual operator
actions, not a script that runs system changes automatically.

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
   restrictions. This is not a sandbox. For example:

   ```json
   {
     "allowedDirectories": ["/absolute/path/to/yesko-workspace"],
     "blockedCommands": ["sudo", "su", "pkexec"]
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

   This stages **six files** in a mode 0700 directory. It changes no
   system config and accepts no key. Optional `--desktop-session` pins
   the active Wayland and, if present, Hyprland session names in the
   worker only. It does not copy cookies, provider keys or bus addresses.
   Omit it for the file canary. Regenerate after session names change.
4. After review, install only the following new system files (not user
   units):

   | From | Destination | Owner / mode |
   | --- | --- | --- |
   | Verified native release | `/usr/local/libexec/yesko-secure-tunnel/{Yesko,yesko-native-worker,yesko-search-worker,yesko-image-worker}` | root:root 0755 |
   | Verified official runtime binary | `/usr/local/libexec/yesko-secure-tunnel/tunnel-client-runtime` | root:root 0755 |
   | Staged `client.yaml` | `/etc/yesko-secure-tunnel/client.yaml` | root:root 0644 |
   | Staged `profile.json` and `workspace-policy.json` | `/etc/yesko-secure-worker/` (same names) | root:desktop-primary-group 0640 |
   | Staged two `.service` and one `.socket` files | `/etc/systemd/system/` (same names) | root:root 0644 |
   | New dedicated runtime key | `/etc/yesko-secure-tunnel/runtime-api-key` | root:root 0400 |

   All executable/config directories and ancestors must be real
   root-owned directories with no nonroot write permission. Use a
   root-owned 0755 `/etc/yesko-secure-worker` directory; the two 0640 files
   inside are read-only to the worker and cannot be changed by its command
   tools. The registry
   worker binaries must be from the same verified Yesko release, with
   the expected exact filenames. Verify checksums before placing them.
   Refuse conflicting files rather than overwrite another installation.
   A root operator must review a private root-owned snapshot of the units
   before installing or loading them; never execute a system unit directly
   from an owner-writable staging directory or follow links during transfer.

   Enter the restricted OpenAI key (Tunnels Read + Use) through a trusted
   root-only local input, never using a secret as command argv or shell
   history. The example units use systemd `LoadCredential` from the
   specified owner-inaccessible file, not an environment variable. Keep
   the source out of all tool workspaces. The desktop worker service
   cannot access the supervisor config/credential paths. A root operator
   can adapt to encrypted systemd credentials after reviewing the unit
   adjustments and validating equivalent access separation.
5. Run the metadata-only preflight as the desktop owner. It checks the
   installed unit files against the staged plan, verifies owned file modes
   and asserts that the desktop user cannot read the key source. It does
   **not** open, hash or display the key:

   ```bash
   python3 -B packaging/secure-tunnel/full_preflight.py \
     --plan /absolute/path/to/new-reviewed-plan
   ```

## Test in order, and cut over only this tunnel

1. On the system manager, load the **three dedicated units**, then start
   **only** `yesko-secure-tunnel.socket`. The worker is socket activated.
   With the supervisor stopped, use the authenticated shim from the actual
   dedicated UID/GID under `no_new_privs` to perform a local initialization,
   tool-list and fixture-root `list_files` check. Test that direct access
   from the desktop or unrelated UID fails. No API key or network is
   needed for this gate. The socket itself is mode 0660, has the exact
   `yesko-secure-mcp` activation descriptor, and has a root-owned parent.
   Qualify control-plane credential isolation with **synthetic** data in a
   separate approved fixture. Never attempt to read a live key in a tool
   call. `full_preflight.py --check-socket` checks the local socket admission
   prerequisites without invoking the worker's tools. The
   [native smoke driver](full_native_smoke.py) is for an approved disposable
   fixture, not an installed live user's workspace. Run it under the
   dedicated non-root UID and primary GID with `no_new_privs`. On a fresh,
   idle fixture use **deny first, allow second** with the same dedicated
   group but distinct fixture UID for deny. A filesystem permission denial
   alone does not prove peer rejection, and a busy socket can also reject
   a connection. The fixture must not have a polling supervisor or
   concurrent clients. The helper expects the exact documented synthetic
   marker and cannot provision accounts or start services.
2. For real ChatGPT validation, use a different canary tunnel ID while
   an old one is running. If you intentionally reuse the same ID after
   local verification, stop only that ID's temporary Yesko client before
   starting the dedicated system supervisor. Do not stop or change UD,
   Tailscale Funnel or the native Local/HTTP Yesko service. One active
   tunnel client only per tunnel ID.
3. Start `yesko-secure-tunnel.service` on the system manager. Check the
   supervisor's loopback `/readyz` and successful control-plane polling
   using the root-only local health URL file
   `/run/yesko-secure-supervisor/health-url` (directory 0700, dedicated
   supervisor-owned). Do not expose or proxy the health service publicly.
   Run `full_preflight.py --check-runtime` as the desktop user to confirm
   both live UIDs and metadata-level credential separation. These checks
   do not prove a ChatGPT call worked.
4. In ChatGPT Plugins, use the dedicated tunnel ID with
   **Authentication: No authentication**. This means no additional
   app OAuth; the private tunnel still controls workspace access and does
   not authorize OS administration. Confirm the connection is private
   to the intended workspace. List only the canary tools and
   invoke `list_files` on the harmless marker. If verified, independently
   review each requested capability and expand the owner allowlist.
   Restart only the dedicated socket worker for an intentional profile
   change; verify the catalog again. Run `Yesko` in an interactive
   terminal. For a verified isolated worker, it discovers the approved
   activity directory from the root-provisioned profile and reads only
   the worker's bounded activity receipt. `Yesko tui --secure-state-dir
   ABSOLUTE_DIRECTORY` overrides discovery. Missing or invalid activity
   stays unknown. This is not a public reachability probe.

## Rollback

Stop only the dedicated system supervisor, Unix socket and socket worker.
If desired, disconnect only this plugin and revoke its own runtime key.
Keep the staging artifacts and approved owner state for review. Do not
remove or modify the existing Universal Developer connector, Local
engine, Tailscale OAuth configuration, or unrelated units. If restoring a
previous test path for the same ID, confirm the system client stopped
first. A successful offline test or active unit alone is never a claim
that the production ChatGPT plugin is connected.
