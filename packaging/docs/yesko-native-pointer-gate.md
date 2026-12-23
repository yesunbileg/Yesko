# Native Wayland pointer: activation gate

**No go for exact-seat, exact-output move/click on Hyprland 0.57.0 or 0.57.2.**
Its advertised Wayland protocol can create a virtual pointer but cannot prove
the requested transaction is still aimed at the intended visible target.
This audit concerns **atomic exact-target** capability claims, not the
guarded foreground input described in [desktop scope](yesko-desktop-controls.md#foreground-input).
Do not promote that guarded route to an atomic guarantee. No fallback to
input commands, focus workarounds, or compositor dispatch strings.

## Verified upstream behavior

| Requirement | Source evidence | Decision |
| --- | --- | --- |
| Exact configured seat | [Creation in 0.57.0](https://github.com/hyprwm/Hyprland/blob/v0.57.0/src/protocols/VirtualPointer.cpp#L120-L152) and [0.57.2](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/protocols/VirtualPointer.cpp#L120-L152) take the `wl_seat` parameter without using it for assignment. The [Wayland extension](https://github.com/swaywm/wlr-protocols/blob/master/unstable/wlr-virtual-pointer-unstable-v1.xml) describes an optional suggested seat, not client-verifiable enforcement. | No named/multi-seat implementation claim. |
| Stable output mapping | [Device creation](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/devices/VirtualPointer.cpp#L23-L39) keeps an output name. [Absolute motion](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/pointer/PointerManager.cpp#L847-L909) resolves it against current outputs and falls back to the desktop bounding box when unresolved. A regular snapshot cannot make resolution and the subsequent event indivisible. | No current-output or global fallback, even after checking a sole seat/output. |
| Atomic target decision | [Virtual pointer handlers](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/protocols/VirtualPointer.cpp#L23-L63) emit movement and button input separately, not at a conditional `frame` commit. [Button routing](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/managers/input/InputManager.cpp#L650-L697) uses the compositor's input state, not a target supplied by the Wayland client. | Neither Wayland synchronization nor a synthetic same-seat click proves target binding under change. |
| Scoped held-button cleanup | [Pointer destruction](https://github.com/hyprwm/Hyprland/blob/v0.57.2/src/managers/input/InputManager.cpp#L1407-L1424) releases only buttons recorded for that device, rather than every device's holds. It still changes the current pointer selection and pointer constraint state. | This is useful cleanup evidence, not an isolation or target guarantee. |

## Before reconsidering

1. Require a compositor interface that validates the owner-configured seat and
   output/target identity at execution, and rejects a stale target or resized,
   removed, mirrored, or disabled output instead of sending the input elsewhere.
2. Reuse the same-owner Wayland socket checks. Require authentic, same-session
   lock and target state; do not assume two same-UID sockets are the same
   compositor. No keyboard, scroll, focus, arbitrary commands, or opt-in
   registry setup as part of this first pointer slice.
3. Verify synthetic fixtures for the exact single movement, visible target and
   safe bounds, invalid/missing seat, missing/replaced output, lock or focus
   changes, cancellation before input, cancellation after a held-button event,
   and disconnect. The latter must release the submitting device's buttons only.
4. Synthetic validation cannot establish behavior on an installed compositor.
   Require a separately authorized disposable-window smoke before live activation.

This source audit did not itself open a live desktop or socket, run a Rust
build, or add a capability.
