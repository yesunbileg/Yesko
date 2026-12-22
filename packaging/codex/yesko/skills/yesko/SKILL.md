---
name: yesko
description: Capture the Wayland desktop or inspect and operate Hyprland windows.
---

# Yesko Local

- `desktop_snapshot`: find connected outputs, workspaces and mapped windows.
- `capture_screenshot`: capture one named output or an explicit rectangular region as PNG.
- `desktop_zoom`: re-capture the visible screen around an explicit global logical point. Use the returned crop geometry and pixel scale for coordinates; it does not capture hidden windows.
- `window_action`: focus, move, toggle floating or close a window using a reference from `desktop_snapshot`. Refresh the snapshot when a reference is stale.

Use Codex's built-in file, search and terminal tools for coding tasks.
