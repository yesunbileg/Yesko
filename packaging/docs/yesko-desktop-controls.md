# Desktop and application capability scope

The owner-approved Local catalog contains twelve tools. Full private Secure Tunnel supports
those same twelve plus the existing ten file, seven process and five search
names (34 selectable). Existing Web allowlists remain explicit, and the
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
| desktop.click, desktop.dnd, desktop.keyboard | desktop_click, desktop_drag, desktop_keyboard, foreground only |
| desktop.hypr, desktop.pointer | Arbitrary compositor dispatch and standalone pointer moves not added |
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

## Foreground input

`desktop_click`, `desktop_drag`, and `desktop_keyboard` require a fresh
window reference from `desktop_snapshot`. The referenced window must
already be focused and unlocked. For pointer tools use global **logical**
coordinates within that window, not PNG pixel coordinates. Keyboard accepts
one short text value or one supported key combination. Do not submit
passwords, passphrases or one-time codes. Prefer semantic UI actions when a
supported control exists; never invoke raw input as a silent fallback.

These are real compositor input events, not direct commands to a background
application. Yesko can refuse an observed lock, stale ref, changed focus or
invalid geometry, but Hyprland's protocol does not have an atomic conditional
delivery operation. Focus, overlays or output geometry could change between
a check and delivery; do not use input with a competing foreground user or
in a sensitive context. No named-seat isolation or cross-output drag is
promised. Dispatch does not prove the application's resulting state. After
uncertain delivery, inspect state; do not automatically replay. No direct
`/dev/uinput`, display policy changes or alternate input fallback are part of
this rollout.

Window observation uses mapped clients only: Hyprland 0.57.2 has an unsafe
all-client formatter path for unmapped surfaces. A close request may be
acknowledged and the window may disappear from that inventory, but that is
reported as `unmapped`, not verified destruction. A closed wait never reports
`matched` solely from absence.

## Explicit owner migration

Keep existing Web allowlists unchanged by default. Choose only the needed
additional names. Read-only: desktop_snapshot, app_list, desktop_wait,
desktop_ui. Effectful: window_action, app_launch, desktop_ui_action,
desktop_click, desktop_drag, desktop_keyboard.

For full Secure Tunnel prepare a new owner-private profile input retaining
existing approved root/state and append only selected names. Keep policy,
tunnel and transport identities unchanged. Render a fresh reviewed full_plan
stage and compare the profile lists; no unexpected supervisor/key/unit
change. Preserve prior profile for rollback before installing the reviewed
root-controlled profile. Restart only the dedicated worker in the normal
owner user manager after accounting for outstanding jobs. Verify tools/list
against the exact selected list; prior explicit 24- and 31-name grants stay
exactly as selected. No public OAuth grant is expanded by this upgrade.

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
