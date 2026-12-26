# Local keyboard navigation: isolated one-tap policy slice

This exact-target policy slice does not add an MCP method and is separate
from the [guarded foreground keyboard tool](yesko-desktop-controls.md#foreground-input).
This Rust policy is compiled only into a synthetic compositor
test. It never opens a display, reads keys or clipboard contents, types
text, changes window focus, or starts a helper. It accepts one explicit
navigation tap, not a chord, command, string, repeat, or release-all action.

## Why an atomic exact-target claim stays out of scope

- [Hyprland v0.57.2's virtual keyboard protocol](https://github.com/hyprwm/Hyprland/blob/v0.57.2/protocols/virtual-keyboard-unstable-v1.xml#L24-L98)
  defines a seat argument and requires a keymap before key events. However,
  [the matching implementation does not use the supplied seat](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/protocols/VirtualKeyboard.cpp#L149-L160).
  Matching a `wl_seat` name client-side alone is not proof of exact routing.
  The protocol also has no request that atomically binds one tap to a verified
  foreground window.
- [Hyprland's device destruction](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/protocols/VirtualKeyboard.cpp#L112-L129)
  conditionally releases that device's pressed keys.
  [The relevant configuration](https://wiki.hypr.land/0.57.0/configuring/core/config-options/#virtualkeyboard)
  defaults release-on-close to off. Do not assume an interrupted socket is a
  confirmed release, or that its virtual-key state is isolated from physical
  input. No keyboard permissions or desktop settings are changed here.
- XDG's [RemoteDesktop portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html)
  provides a visible owner approval and optional EIS connection where supported.
  The [upstream Hyprland portal's declared interfaces](https://github.com/hyprwm/xdg-desktop-portal-hyprland/blob/master/hyprland.portal)
  do not include RemoteDesktop; [the proposed backend is an open PR](https://github.com/hyprwm/xdg-desktop-portal-hyprland/pull/402).
  InputCapture is not a substitute. This isolated policy has no fallback.

## Gate to integrate a native adapter

Require an owner-configured canonical private compositor socket, matching
same-UID peer credentials, one unambiguous configured seat proven to receive
the event, and a one-use approval minted only by the local owner UI for the
currently visible foreground target. The adapter must reject a stale focus
serial at delivery, not silently focus that window. Use a dedicated virtually
isolated keyboard with a compositor-supported cleanup contract. Require that
the selected protocol/backend can confirm release or removal with its owned
keys cleared, including disconnect. No global key-up, no effect on another
device's held keys, and no retry after uncertain delivery.

The transaction emits a balanced down/up for one approved navigation key. It
attempts up even after cancellation, shutdown, or a failed down acknowledgment.
An unconfirmed up falls back only to confirmed destruction of its own device.
If neither works the lane remains blocked. This cannot guarantee effects after
a compositor or OS failure; do not report cleanup as successful without a
receipt. Proof and press share a 2 s budget; release and device-close each
have a separate 500 ms deadline. The adapter must honor every deadline.

The synthetic fixture has no desktop dependencies:

```sh
cargo test --locked -p yesko-core --test platform_keyboard_tap
```

Promotion requires a separately authorized, isolated test session proving
same-UID rejection, stable seat/focus, release on process/socket teardown,
no interaction with another input device, and no effects on the user's
foreground session. Do not infer these from a synthetic pass.
