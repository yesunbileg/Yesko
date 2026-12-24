---
name: yesko
description: Capture the Wayland desktop or inspect and operate Hyprland windows.
---

# Yesko Local

- `desktop_snapshot`: find connected outputs, workspaces and mapped windows.
- `capture_screenshot`: capture one named output or an explicit rectangular region as PNG.
- `desktop_zoom`: re-capture the visible screen around an explicit global logical point. Use the returned crop geometry and pixel scale for coordinates; it does not capture hidden windows.
- `window_action`: focus, move, toggle floating or close a window using a reference from `desktop_snapshot`. Refresh the snapshot when a reference is stale.

- `app_list`: enumerate supported installed apps and their IDs.
- `app_launch`: launch an explicitly selected installed application ID.
- `desktop_wait`: bounded observation of a selected window condition.
- `desktop_ui`: inspect the selected window's supported semantic structure.
- `desktop_ui_action`: activate a supported one-shot node from that window. Refresh stale references, stop at protected authentication surfaces, do not substitute raw keyboard/pointer input.

- `desktop_click`: click one logical point in an unlocked, already focused window.
- `desktop_drag`: drag between two logical points inside that same window.
- `desktop_keyboard`: type short text or press one supported key combination in the already focused window.

Use a fresh reference from `desktop_snapshot`. No background input or automatic
refocus. Do not type credentials or replay an uncertain result. Verify the
app's changed state independently; compositor delivery is not atomic with the
focus check.

`Blender` and `Messenger` expose only their configured action groups. Discover
an exact action's schema on demand, rather than assuming backend availability
or a catalog. Do not call a mutating action unless the user authorized it.

Use Codex's built-in file, search and terminal tools for coding tasks.
