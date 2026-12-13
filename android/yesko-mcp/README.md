# Yesko MCP for Android / Termux (experimental)

This **standalone Rust executable** targets Android phones running Termux.
It needs a local MCP client, not a laptop or a desktop server. Test it on
your phone before relying on it.

Unlike the Linux/Hyprland Yesko service, this build only exposes three
read-only local tools:

- `device_info`: OS, architecture, configured root, transport.
- `list_files`: list entries inside the configured Termux root.
- `read_file`: read UTF-8 text files inside the root, up to 256 KiB.

It **cannot** execute commands, write files, read another app's private data,
interact with Android UI, or connect directly to the ChatGPT Android app.
It uses **MCP stdio**, which requires an MCP client to launch it as a child
process (or a future separately reviewed bridge). No HTTP port is opened.

## 1. Install Termux

Install the current official Termux application from F-Droid or from
[Termux's official GitHub releases](https://github.com/termux/termux-app/releases).
Avoid mixing APK sources.

## 2. Build directly on the phone

In Termux, install the build tools:

```sh
pkg update
pkg upgrade
pkg install rust git
```

If Git doesn't already have access to the private repository, use the
[GitHub CLI browser login](https://cli.github.com/manual/gh_auth_login)
with an authorized account. **Never paste a token into chat.**

```sh
pkg install gh
gh auth login --hostname github.com --git-protocol https --web
gh auth setup-git --hostname github.com
```

For a fresh checkout, clone `main` under your Termux home. Build inside
`android/yesko-mcp`: this crate has its own `Cargo.lock`, separate from
the desktop workspace. Both CI jobs use this same lockfile.

```sh
cd "$HOME" &&
git clone --branch main --depth 1 https://github.com/yesunbileg/Yesko.git &&
cd Yesko/android/yesko-mcp &&
cargo build --locked --release &&
./target/release/yesko-android-mcp --help
```

## 3. Start the MCP process

The server **requires an explicit folder** to prevent accidentally exposing
Termux's private GitHub, SSH or app config files:

```sh
mkdir -p ~/yesko-shared
./target/release/yesko-android-mcp --root "$HOME/yesko-shared"
```

The server waits on stdin for JSON-RPC messages. It does not show an
interactive chat or open a network port. Press **Ctrl+D** on an empty
line to stop this manual run before continuing.

An MCP client that supports stdio should configure the executable with
the **absolute Termux path**, e.g.:

```json
{
  "mcpServers": {
    "yesko-android": {
      "command": "/data/data/com.termux/files/home/Yesko/android/yesko-mcp/target/release/yesko-android-mcp",
      "args": ["--root", "/data/data/com.termux/files/home/yesko-shared"]
    }
  }
}
```

This example is **client configuration**, not a Termux command.
The exact settings vary by your MCP client.

## 4. Validate

Native test suite:

```sh
cargo test --locked --all-targets
```

A successful test run on Linux or a successful Android cross-compile on GitHub
does **not** establish a successful Android runtime test. Validate on the
phone before trusting it.

```sh
printf '%s\n' \
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"termux","version":"1"},"capabilities":{}}}' \
'{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' \
'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
| ./target/release/yesko-android-mcp --root "$HOME/yesko-shared"
```

The last response should list `device_info`, `list_files`, and `read_file`.

## Design limits

- Android target: `aarch64-linux-android`; the local Termux Rust package
  provides the native compiler.
- This standalone crate uses only `serde_json` and standard Rust libraries.
  No root privilege or special Android permission is required for files in
  Termux's private home.
- The server never starts a shell, never listens on a network interface and
  never writes user files. It remains experimental.
- The root check canonicalizes paths and denies symlink leaves. It is
  **not a hardened race-free sandbox** against a malicious concurrent process.
  Use only directories controlled by you.
- An Android GUI app or APK is **not included**. Termux is the runtime.
