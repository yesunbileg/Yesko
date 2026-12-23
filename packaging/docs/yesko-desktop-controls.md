# Desktop and application capability scope

The owner-approved Local catalog contains nine tools. Full Web supports
those same nine plus the existing ten file, seven process and five search
names (31 selectable). Existing Web allowlists remain explicit, and the
same-owner private stdio canary remains at 13.

## Donor inventory: 23 registered capability IDs

These were observed in live OmniMCP core metadata, not executed actions.

| OmniMCP IDs | Yesko scope |
| --- | --- |
| desktop.screenshot, desktop.zoom | capture_screenshot, desktop_zoom (existing) |
| desktop.state | desktop_snapshot (existing Local, now opt-in Web) |
| desktop.focus, desktop.close | window_action, typed subset only |
| app.list | app_list |
| app.launch, desktop.launch | app_launch, selected installed app ID only |
| desktop.wait | desktop_wait, bounded observation |
| desktop.ui | desktop_ui and separate desktop_ui_action for supported semantic nodes |
| desktop.click, desktop.dnd, desktop.hypr, desktop.keyboard, desktop.pointer | Raw input/drag/compositor actions not added |
| desktop.binds, desktop.marks, desktop.notifications, desktop.open_folder, desktop.sequence, desktop.theme, desktop.theme_status, desktop.themes | Not added |

No standalone clipboard ID was advertised. Browser, Android and other donor
domains are outside this expansion. Registry/schema evidence is not a native
action receipt for a real desktop. App launch may open or focus an app by
normal desktop behavior, and is not a background-placement guarantee.
Application launch is installed desktop metadata execution as ordinary owner
UID, not a restrictive command sandbox. Catalog excludes symlinked/ambiguous,
hidden and unsupported XDG entries; a successful launcher exit is acceptance,
not a visible window guarantee. UI structure exposes only bounded role/state
and action tokens, not labels, text or values; action accepts a single supported
noneditable button and does not verify the app-level postcondition.

## Explicit owner migration

Keep existing Web allowlists unchanged by default. Choose only the needed
additional names. Read-only: desktop_snapshot, app_list, desktop_wait,
desktop_ui. Effectful: window_action, app_launch, desktop_ui_action.

For full Secure Tunnel prepare a new owner-private profile input retaining
existing approved root/state and append only selected names. Keep policy,
tunnel and transport identities unchanged. Render a fresh reviewed full_plan
stage and compare the profile lists; no unexpected supervisor/key/unit
change. Preserve prior profile for rollback before installing the reviewed
root-controlled profile. Restart only the dedicated worker in the normal
owner user manager after accounting for outstanding jobs. Verify tools/list
against the exact selected list; the old explicit 24 names stay 24.

Tailscale OAuth pins the exact enabled catalog in the persistent issuer
binding. It refuses startup if existing binding and requested set differ.
Use new owner-private issuer state following existing provisioning and
fresh owner approval/pairing, keeping old state intact. An old access/refresh
token cannot acquire the new grant by merely changing configuration.
Neither route modifies the other service or OS auth policy, and approved
Local installation authorizes no Web addition.

Existing explicit desktop-session provisioning may include a validated
XDG_CURRENT_DESKTOP; arbitrary custom XDG paths and credentials are not
automatically inherited. An unavailable application or semantic action is
an explicit limit, never a reason to substitute raw input or claim success.
