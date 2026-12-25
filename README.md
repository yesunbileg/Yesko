# Yesko

Personal Rust-first computer-use MCP for Arch Linux, Hyprland and Caelestia Shell.

## Goals

- **Rust-first:** native, lightweight, clean architecture without duplication.
- **Speed:** low RAM/CPU use, optimized concurrency and token-efficient tools.
- **Local / Web:** local Codex/OpenCode; ChatGPT via Secure Tunnel; Claude and other AI clients via a separate Tailscale OAuth route.
- **Tools:** improve correctness, preserve existing features and keep simple tasks simple.
- **Multi-agent:** coordinate multiple AI clients under leaders, avoid concurrent build overload, and enable OpenCode/Codex subagent tools.
- **Reliability:** stable boot, sleep/wake and reconnect without unnecessary dependencies, fallbacks, services or caches.
- **TUI:** preserve the native design; fix small UI/UX and backend-state issues.

![Yesko dashboard](docs/images/yesko-dashboard.png)

![Yesko Developer Tools](docs/images/yesko-developer-tools.png)

*Actual TUI in an isolated preview; live connections intentionally not attached.*

[Detailed documentation →](docs/README-full.md)
