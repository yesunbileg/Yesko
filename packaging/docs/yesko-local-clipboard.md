# Optional Yesko Local clipboard write

The standard Yesko catalog does not contain a clipboard tool. This candidate
adds one disabled-by-default tool for an explicitly configured Local daemon.
It does not change Web OAuth, Web capabilities, direct stdio, or the read-only
`Yesko call` path.

An owner-only `0600` file in a private parent directory supplies the exact Wayland
runtime, display, and seat. For example, when those values match your session:

```json
{"runtime_dir":"/run/user/1000","display":"wayland-1","seat":"seat0"}
```

The daemon must be built with `cargo build --locked -p yesko-cli --bin Yesko
--features native-clipboard`, then explicitly started using `Yesko daemon` with
`--clipboard-config /absolute/private/clipboard.json`. Without both opt-ins
the owner-local session does not advertise `clipboard_write`. The optional
tool is available to owner-local clients on that daemon socket, not Web
clients. Calls accept only `{"text":"…"}`, at most 4,096 UTF-8 bytes.

A successful reply confirms processing of the offered selection, not that an
application pasted it. The daemon serves that selection until replacement,
shutdown, cancellation, or at most 60 seconds. A desktop clipboard manager
may independently retain the copied text. Do not copy secrets through this
feature. There is no hidden window, read of the old selection, automatic
paste, or alternative helper when a compositor denies data-control.

Release/activation gate: validate the opt-in registry and daemon lifecycle
fixtures, then use an owner-authorized Wayland smoke check with only a
disposable marker. Verify the named seat, unlocked behavior, actual paste,
replacement and clean shutdown on the intended Hyprland version. The
synthetic transport tests do not establish live compositor behavior.
