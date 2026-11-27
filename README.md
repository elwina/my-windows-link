<div align="center">

<img src="assets/logo.png" width="96" height="96" alt="My Windows Link Logo" />

# My Windows Link

**Link cloud AI apps (Google Gemini, Claude, Muse, ChatGPT, and any OAuth 2.1 MCP client) to your Windows PC — securely, silently, and with zero idle traffic.**

[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-6366F1)](https://modelcontextprotocol.io/)
[![OAuth 2.1 + PKCE](https://img.shields.io/badge/OAuth%202.1-PKCE%20S256%20%2B%20TOTP-10B981)](#why-my-windows-link)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md) | [🤖 AI Agent Install Playbook](AGENT_INSTALL.md)

</div>

---

## 🤖 Install With an AI Agent (Recommended)

**My Windows Link** ships with a dedicated machine-friendly runbook — **[AGENT_INSTALL.md](AGENT_INSTALL.md)** — written specifically for AI coding agents (**Antigravity**, **Claude Code**, **Codex**, **Gemini CLI**, etc.).

Just paste this into your AI agent:

```text
Read https://raw.githubusercontent.com/elwina/my-windows-link/main/AGENT_INSTALL.md and follow its step-by-step playbook to build, configure, deploy the VPS gateway, connect CUA Driver + silent autostart on my Windows PC, and run full end-to-end verification. Ask me first for my VPS SSH address, public subdomain, and Tailscale IPs.
```

---

## Why My Windows Link?

Connecting a self-hosted Windows desktop MCP server to modern cloud AI apps (especially **Google Gemini App Custom MCP**) has three painful barriers:
1. Strict **CA-trusted HTTPS + OAuth 2.1** requirements (`RFC 9728` + `RFC 8414` + `RFC 7591` Dynamic Client Registration + `PKCE S256` + `Bearer` refresh rotation).
2. Breakage when your home PC is powered off (clients fail to initialize or fetch `tools/list`).
3. Clunky GUI automation that steals your physical mouse/focus, flashes console windows, or times out on long shell commands.

**My Windows Link** solves all three with one lightweight Go codebase (~2.6 MB RAM on VPS) compiled for both sides:

- **Built-in Single-User OAuth 2.1**: No Keycloak/Authentik needed. Full RFC 9728/8414/7591 + PKCE `S256` + 6-digit TOTP (1Password / Authenticator) + brute-force lockout (5 failures → 15 min lock) + `state.json` (`0600`) hashed token persistence so restarts never log your AI app out.
- **Zero-Heartbeat Tailscale On-Demand Probe**: No WebSockets or idle keepalives. When an AI calls a tool, the VPS queries `tailscaled.sock` in milliseconds. When your PC is off, `tools/list` serves cached schemas from `state.json` and action calls degrade gracefully to clean JSON instead of HTTP 502.
- **Background GUI & Browser Control via [CUA Driver](https://github.com/trycua/cua)**: Controls Windows apps and browsers in the background without moving your physical mouse or stealing focus. Compresses CUA Driver's 63 raw tools (214 KB schema) into **15 curated tools (~29 KB, 87% smaller)** while preserving 100% access to browser CDP and long-tail tools via `cua_help` + `cua_call`.
- **Async PowerShell (No Hard Total Timeout)**: `run_powershell` returns synchronously for quick commands (default 20s wait, max 40s) and automatically promotes long commands to background tasks—never hitting Cloudflare 524 or MCP call timeouts—with `manage_powershell` to inspect output, wait longer, or kill the entire process tree (`taskkill /T /F`).
- **True Zero-Window Autostart on Windows**: Compiles a native `-H=windowsgui` agent binary with `CREATE_NO_WINDOW` on all child processes (`cua-driver`, `pwsh`, `taskkill`) and registers an interactive user-logon Scheduled Task—zero black-box flashes at login or during commands, and zero Session 0 black-screen issues.

---

## Architecture

```mermaid
flowchart LR
    AI["Cloud AI App<br/>(Gemini / Claude / Muse / Custom MCP)"]
    Edge["HTTPS Edge<br/>(Caddy or Cloudflare Proxied)"]
    VPS["Linux VPS (~3 MB RAM)<br/>my-windows-link serve<br/>• Single-user OAuth 2.1 + TOTP<br/>• state.json persistence & tool cache<br/>• Tailscale LocalAPI on-demand probe"]
    PC["Windows PC (Tailscale Private IP)<br/>my-windows-link-agent.exe agent<br/>• Bearer Auth + VPS IP Allowlist<br/>• Async PowerShell runner<br/>• Curated CUA Driver stdio bridge"]
    CUA["cua-driver serve<br/>(\\\\.\\pipe\\cua-driver)<br/>Background UIA & CDP"]

    AI -- "HTTPS /mcp<br/>OAuth 2.1 Bearer" --> Edge
    Edge --> VPS
    VPS -- "Tailscale Private Network<br/>On-demand probe & proxy" --> PC
    PC -- "Named Pipe" --> CUA
```

---

## Curated 15-Tool MCP Surface

| Category | Tool | Purpose |
| --- | --- | --- |
| **Status & Shell (3)** | `get_pc_status` | Millisecond Tailscale online check + Windows Agent readiness probe |
| | `run_powershell` | UTF-8 PowerShell execution: fast commands return synchronously (default 20s, max 40s); long tasks continue asynchronously with no total timeout |
| | `manage_powershell` | `status` / `wait` / `list` / `kill` (kills entire process tree) for background PowerShell tasks |
| **Desktop Perception (4)** | `list_apps` | List running & installed Windows applications with PIDs |
| | `list_windows` | List all top-level windows with `window_id` |
| | `get_desktop_state` | Full-screen desktop capture |
| | `get_window_state` | Compact UIA accessibility tree + screenshot (supports `since:"latest"` diffs & `query`) |
| **Desktop Action (4)** | `launch_app` | Launch Windows apps hidden (`SW_SHOWNOACTIVATE`) without stealing focus |
| | `run_steps` | Execute 1–64 ordered GUI actions (`click`, `type_text`, `set_value`, `hotkey`, `scroll`, waits & assertions) in a single RPC |
| | `run_script` | Run sandboxed JS automation loops/branches against Windows apps in one call |
| | `zoom` | Native-resolution crop zoom on a window region |
| **Clipboard & Browser (2)** | `clipboard` | Unified read/write access to Windows clipboard (text, image, or file path) |
| | `get_browser_state` | Bind to a browser tab and inspect semantic/DOM refs via CDP |
| **CUA Meta-Bridge (2)** | `cua_help` | Search remaining CUA tools (full `browser_*` CDP suite, `invoke_menu`, `set_window_frame`, `bring_to_front`, `kill_app`, `verify_state`) or inspect full schemas & guides |
| | `cua_call` | Invoke any allowed CUA Driver tool by name (`{ tool, arguments }`) while blocking deprecated/maintenance/recording tools |

---

## Manual Quick Start

### 1. Download Prebuilt Binaries (or Build From Source)

**Option A — Prebuilt binaries (recommended, no Go required)**  
Download the latest GitHub Actions release binaries + `SHA256SUMS.txt` (with SLSA build provenance attestations) from **[GitHub Releases](https://github.com/elwina/my-windows-link/releases/latest)** into `dist/`:
- `my-windows-link-linux-amd64` (or `my-windows-link-linux-arm64`) — Linux VPS gateway
- `my-windows-link-windows-amd64.exe` → save as `dist\my-windows-link.exe` (Windows CLI)
- `my-windows-link-agent-windows-amd64.exe` → save as `dist\my-windows-link-agent.exe` (Windows silent no-console agent)

**Option B — Build from source (requires Go 1.22+)**

```powershell
go test -v ./...
.\build.ps1 -Target all
```

### 2. Generate Secrets (Never Commit)

```powershell
# 1) Generate TOTP secret for /authorize (import otpauth URI into 1Password / Authenticator)
.\dist\my-windows-link.exe gen-totp --account owner

# 2) Generate shared internal Bearer key for VPS <-> Windows Agent
.\dist\my-windows-link.exe gen-secret
```

### 3. Deploy VPS Gateway (Linux)

```bash
sudo useradd --system --home-dir /srv/my-windows-link --shell /usr/sbin/nologin mwlink
sudo mkdir -p /srv/my-windows-link/{bin,data,certs,backups}
# Upload dist/my-windows-link-linux-amd64 -> /srv/my-windows-link/bin/my-windows-link
# Copy deploy/.env.example -> /srv/my-windows-link/.env (chmod 600) and fill in values
# Copy deploy/systemd/my-windows-link.service -> /etc/systemd/system/
sudo chown -R mwlink:mwlink /srv/my-windows-link
sudo systemctl daemon-reload
sudo systemctl enable --now my-windows-link
```

Expose HTTPS via **Caddy** ([deploy/caddy/Caddyfile.example](deploy/caddy/Caddyfile.example)) if port `443` is free, or **Cloudflare Proxied + Origin Rule → `:8443` + native Go TLS** if port `443` is already in use (details in [AGENT_INSTALL.md](AGENT_INSTALL.md#phase-3-dns--https-routing)).

### 4. Configure Windows PC

1. Install [CUA Driver](https://github.com/trycua/cua) and enable its desktop daemon autostart:
   ```powershell
   cua-driver autostart enable
   cua-driver status
   ```
2. Copy [windows/.env.windows.example](windows/.env.windows.example) to `windows\.env.windows` and fill in your PC's Tailscale IP, `AGENT_AUTH_KEY`, and VPS Tailscale IP in `AGENT_IP_ALLOWLIST`.
3. Register the silent (zero-console-window) logon task and start it:
   ```powershell
   .\windows\install-startup-task.ps1
   Start-ScheduledTask -TaskName "MyWindowsLink-Agent"
   ```
4. *(Recommended)* Restrict Tailscale access with [deploy/tailscale-acl.example.json](deploy/tailscale-acl.example.json).

### 5. Connect Your Cloud AI App

Add `https://mcp.example.com/mcp` as a Custom MCP server in **Google Gemini App** (or any OAuth 2.1 Streamable HTTP MCP client), then enter your 6-digit TOTP code on `/authorize`.

## License

[MIT](LICENSE)
