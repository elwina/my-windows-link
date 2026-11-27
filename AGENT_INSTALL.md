# AI Agent Automated Installation Playbook — My Windows Link

> **For Human Users**: Copy and send this prompt to your AI coding agent (**Antigravity**, **Claude Code**, **Codex**, **Gemini CLI**, etc.):
>
> - **English**: `Read AGENT_INSTALL.md in https://github.com/elwina/my-windows-link and follow its step-by-step playbook to build, configure, deploy the VPS gateway, connect CUA Driver + silent autostart on my Windows PC, and run end-to-end verification. Ask me first for my VPS SSH address, public subdomain, and Tailscale IPs.`
> - **中文**: `请阅读 https://github.com/elwina/my-windows-link 中的 AGENT_INSTALL.md，严格按里面的分阶段剧本帮我完成编译、VPS 网关部署、本机 CUA Driver 与无黑框自启配置，并跑完端到端验证。开始前先向我确认我的 VPS SSH 地址、公网子域名和 Tailscale IP。`

> **For AI Agents**: This document is your authoritative, end-to-end execution spec for installing **My Windows Link** across a Linux VPS (public OAuth 2.1 MCP gateway) and a Windows PC (local CUA Driver + Async PowerShell agent). Execute every phase in order, obey all safety rules, and complete the automated E2E checklist before reporting done.

---

## 0. Hard Safety Rules (Non-Negotiable)

1. **Secrets Hygiene**:
   - NEVER commit, log publicly, or write into docs any of: `AUTH_TOTP_SECRET`, `AUTH_PASSWORD`, `TARGET_MCP_AUTH_KEY`, `AGENT_AUTH_KEY`, or private TLS keys.
   - Store VPS secrets ONLY in `/srv/my-windows-link/.env` with `chmod 600` owned by the dedicated service user.
   - Store Windows secrets ONLY in `windows\.env.windows` (already gitignored).
   - Deliver the generated `otpauth://` TOTP URI directly to the user in your final reply so they can import it into 1Password / Authenticator.
2. **Never Break Existing VPS Services on Port 443**:
   - Inspect `ss -tlnp` on the VPS BEFORE setting up HTTPS.
   - If TCP port `443` is already occupied (e.g. `xray`, `nginx`, another reverse proxy), **DO NOT stop or modify it**. Automatically select **Branch B (Cloudflare Proxied + Origin Rule → `:8443` + native Go TLS)**.
3. **Never Register the Windows Agent as a Session 0 Service**:
   - Always use the provided interactive-logon Scheduled Task (`LogonType Interactive`) launching the no-console binary `dist\my-windows-link-agent.exe` (`-H=windowsgui`).
   - Do not leave GUI automation running inside a headless/agent subshell—start it via the interactive Scheduled Task so it operates in the user's live desktop session.
4. **Never Add CSP `form-action 'self'` to `/authorize`**:
   - Chromium enforces `form-action` across `POST -> 302` redirect chains and will silently block redirecting back to Google (`oauth-redirect.googleusercontent.com`) or other OAuth callbacks.

---

## 1. Inputs to Confirm With the User First

Before touching remote servers or DNS, confirm the following values (auto-detect local Windows Tailscale values first so the user has less to type):

| Parameter | Example | How to Obtain |
| --- | --- | --- |
| `VPS_SSH` | `root@100.64.0.10` | Ask user |
| `VPS_PUBLIC_IP` | `203.0.113.10` | Ask user or detect on VPS |
| `VPS_TS_IP` | `100.64.0.10` | From `tailscale status` |
| `PUBLIC_SUBDOMAIN` | `pc.example.com` | Ask user (must support CA-trusted HTTPS) |
| `DNS_PROVIDER` | Cloudflare / other | Ask user (use Cloudflare MCP/API if connected, else give exact records) |
| `WINDOWS_TS_HOST` & `WINDOWS_TS_IP` | `my-pc` / `100.64.0.20` | Auto-detect locally via `tailscale ip -4` and `tailscale status` |

---

## Phase 1: Pre-flight Environment Inspection

Run local Windows checks and remote VPS checks in parallel:

### 1A. Local Windows PC
```powershell
go version
tailscale ip -4
tailscale status
cua-driver --version
cua-driver status
cua-driver autostart status
Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue
```
Verify:
- **Go 1.22+** is installed.
- **Tailscale** is connected with a `100.x.x.x` IPv4 address.
- **CUA Driver** (`cua-driver`) is installed. If missing, ask the user to install it from https://github.com/trycua/cua, then run:
  ```powershell
  cua-driver autostart enable
  cua-driver autostart kick
  ```
- Local port `8000` (or user-selected port) on `WINDOWS_TS_IP` is free.

### 1B. Remote Linux VPS
```bash
ssh <VPS_SSH> "uname -a; free -m; ss -tlnp; ls -la /var/run/tailscale/tailscaled.sock; which caddy nginx 2>/dev/null || true"
```
Choose the HTTPS deployment branch based on inspection:
- **Branch A (Caddy Reverse Proxy on `:443`)**: Port `443` and `80` are free, DNS is DNS-only (`proxied: false`), and VPS has spare RAM for Caddy.
- **Branch B (Native Go TLS on `:8443` + Cloudflare Proxied + Origin Rule)**: Port `443` is already in use OR VPS has ≤ 1 GB RAM and DNS is on Cloudflare. *(Recommended when `443` is busy — adds only ~2.6 MB RAM and zero extra processes!)*

---

## Phase 2: Obtain Binaries & Generate Secrets

Prefer downloading the verified GitHub Actions prebuilt binaries from the latest release (no Go toolchain required). Fall back to building from source if the user modified code or wants a custom build.

### Option A — Download Verified Prebuilt Binaries (Recommended, No Go Needed)
Download from `https://github.com/elwina/my-windows-link/releases/latest` and verify `SHA256SUMS.txt`:
- Linux VPS (`amd64` or `arm64`): `my-windows-link-linux-amd64` (or `my-windows-link-linux-arm64`)
- Windows CLI → save to `dist\my-windows-link.exe` (`my-windows-link-windows-amd64.exe`)
- Windows silent no-console agent → save to `dist\my-windows-link-agent.exe` (`my-windows-link-agent-windows-amd64.exe`)

### Option B — Build From Source (Requires Go 1.22+)
```powershell
go vet ./...
go test -v ./...
.\build.ps1 -Target all
```

### Generate Secrets (Required for Both Options)
```powershell
# Generate TOTP secret (keep private; hand URI to user in Phase 7)
.\dist\my-windows-link.exe gen-totp --issuer "MyWindowsLink" --account "owner"

# Generate shared Bearer secret for VPS <-> Windows Agent
.\dist\my-windows-link.exe gen-secret
```

---

## Phase 3: DNS & HTTPS Routing

### Branch A — Port `443` Free (DNS-Only + Caddy)
1. Create DNS `A` record: `<PUBLIC_SUBDOMAIN>` → `<VPS_PUBLIC_IP>` (DNS-only, not proxied).
2. Configure Caddy using [deploy/caddy/Caddyfile.example](deploy/caddy/Caddyfile.example), proxying `<PUBLIC_SUBDOMAIN>` → `127.0.0.1:8080`, then reload Caddy.
3. Set in VPS `.env`:
   ```dotenv
   LISTEN_ADDR=127.0.0.1:8080
   TLS_CERT_FILE=
   TLS_KEY_FILE=
   ```

### Branch B — Port `443` Occupied or Low-RAM VPS (Cloudflare Proxied + Origin Rule `:8443`)
1. Verify Cloudflare Zone SSL/TLS mode is `full` (or `strict` if using a Cloudflare Origin CA certificate).
2. Create Cloudflare DNS `A` record:
   - `name`: `<PUBLIC_SUBDOMAIN>`
   - `content`: `<VPS_PUBLIC_IP>`
   - `proxied`: `true` (Orange Cloud provides CA-trusted HTTPS on standard port `443` to Gemini/Claude/Muse).
3. Create/update Cloudflare **Origin Rule** (ruleset phase `http_request_origin`):
   - Expression: `(http.host eq "<PUBLIC_SUBDOMAIN>")`
   - Action: `route` → `origin.port = 8443`
4. Generate a 10-year ECDSA TLS certificate on the VPS (or install a Cloudflare Origin CA certificate):
   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
     -keyout /srv/my-windows-link/certs/origin.key \
     -out /srv/my-windows-link/certs/origin.crt \
     -subj "/CN=<PUBLIC_SUBDOMAIN>" \
     -addext "subjectAltName=DNS:<PUBLIC_SUBDOMAIN>"
   ```
5. Set in VPS `.env`:
   ```dotenv
   LISTEN_ADDR=0.0.0.0:8443
   TLS_CERT_FILE=/srv/my-windows-link/certs/origin.crt
   TLS_KEY_FILE=/srv/my-windows-link/certs/origin.key
   ```

---

## Phase 4: Deploy VPS Gateway (`/srv/my-windows-link`)

> **PowerShell → Linux SSH Note**: Always strip CR (`-replace "`r",""`) before piping here-strings into `ssh ... "bash -s"`, and run `sed -i 's/\r$//'` on uploaded `.service` files.

1. Create dedicated user & `/srv` directory layout:
   ```bash
   id -u mwlink >/dev/null 2>&1 || useradd --system --home-dir /srv/my-windows-link --shell /usr/sbin/nologin mwlink
   mkdir -p /srv/my-windows-link/{bin,data,certs,backups}
   ```
2. Upload binary and systemd service:
   ```powershell
   scp dist/my-windows-link-linux-amd64 <VPS_SSH>:/srv/my-windows-link/bin/my-windows-link.new
   scp deploy/systemd/my-windows-link.service <VPS_SSH>:/etc/systemd/system/my-windows-link.service
   ```
3. Write `/srv/my-windows-link/.env` based on [deploy/.env.example](deploy/.env.example):
   - `PUBLIC_BASE_URL=https://<PUBLIC_SUBDOMAIN>`
   - `AUTH_TOTP_SECRET=<GENERATED_TOTP_SECRET>`
   - `TARGET_TS_HOST=<WINDOWS_TS_HOST>`
   - `TARGET_TS_IP=<WINDOWS_TS_IP>`
   - `TARGET_MCP_AUTH_KEY=<GENERATED_SHARED_KEY>`
   - `TOOL_CALL_TIMEOUT=55s`
4. Harden permissions and enable systemd:
   ```bash
   sed -i 's/\r$//' /etc/systemd/system/my-windows-link.service
   mv /srv/my-windows-link/bin/my-windows-link.new /srv/my-windows-link/bin/my-windows-link
   chmod 755 /srv/my-windows-link/bin/my-windows-link
   chmod 600 /srv/my-windows-link/.env
   chmod 600 /srv/my-windows-link/certs/origin.key 2>/dev/null || true
   chmod 644 /srv/my-windows-link/certs/origin.crt 2>/dev/null || true
   chmod 700 /srv/my-windows-link/data /srv/my-windows-link/certs
   chown -R mwlink:mwlink /srv/my-windows-link
   systemctl daemon-reload
   systemctl enable --now my-windows-link
   systemctl is-active my-windows-link
   ```

---

## Phase 5: Configure Silent Windows PC Agent (Zero Console Window)

1. Ensure CUA Driver daemon autostart is enabled and running:
   ```powershell
   cua-driver autostart enable
   cua-driver status
   ```
2. Write `windows\.env.windows` (gitignored):
   ```dotenv
   AGENT_LISTEN_ADDR=<WINDOWS_TS_IP>:8000
   AGENT_AUTH_KEY=<GENERATED_SHARED_KEY>
   AGENT_IP_ALLOWLIST=<VPS_TS_IP>,<WINDOWS_TS_IP>
   CUA_DRIVER_BIN=cua-driver
   CUA_DRIVER_SOCKET=\\.\pipe\cua-driver
   AGENT_LOG_FILE=windows\agent.log
   ```
3. Register and start the silent interactive-logon Scheduled Task:
   ```powershell
   .\windows\install-startup-task.ps1
   Start-ScheduledTask -TaskName "MyWindowsLink-Agent"
   Start-Sleep -Seconds 2
   ```
4. Verify zero-window process & CUA connection:
   ```powershell
   curl.exe -sS http://<WINDOWS_TS_IP>:8000/healthz
   # Expected: {"cua_connected":true,"mode":"agent","status":"ok"}
   Get-Process -Name "my-windows-link-agent" | Select-Object Id, ProcessName, MainWindowHandle
   # Expected: MainWindowHandle = 0
   ```

---

## Phase 6: Automated End-to-End Verification Checklist

Execute and confirm EVERY check below before handing off:

1. **Public HTTPS & OAuth 2.1 Discovery**:
   - `GET https://<PUBLIC_SUBDOMAIN>/healthz` → `200 OK`
   - `GET https://<PUBLIC_SUBDOMAIN>/.well-known/oauth-protected-resource` → `200 OK`
   - `GET https://<PUBLIC_SUBDOMAIN>/.well-known/oauth-authorization-server` → `200 OK`
   - `POST https://<PUBLIC_SUBDOMAIN>/mcp` (without token) → `401 Unauthorized` + `WWW-Authenticate` pointing to `resource_metadata`
2. **VPS → Windows Tailscale Reachability**:
   - From VPS: `curl -sS --max-time 3 http://<WINDOWS_TS_IP>:8000/healthz` → `{"cua_connected":true,"mode":"agent","status":"ok"}`
3. **Full OAuth 2.1 + MCP Proxy Round-Trip**:
   - `POST /register` → `201 Created` (verify `redirect_uris` returned verbatim)
   - `GET /authorize` → `200 OK` (verify `Content-Security-Policy` does **not** include `form-action`)
   - `POST /authorize` with live TOTP → `302 Found` with `code` & `state`
   - `POST /token` with PKCE `S256` verifier → `200 OK`, `token_type: "Bearer"`, `expires_in`
   - `POST /mcp` `tools/list` → **15 tools** returned and cached into `/srv/my-windows-link/data/state.json`
   - `POST /mcp` `tools/call` `get_pc_status` → `status: "ready"`, `online: true`, `mcp_ready: true`
   - `POST /mcp` `tools/call` `list_windows` → returns real interactive desktop windows
   - `POST /mcp` `tools/call` `run_powershell` (fast UTF-8 command) → `status: "completed"`, `exit_code: 0`
   - `POST /mcp` `tools/call` `run_powershell` (sleep command with `wait_seconds: 1`) → `status: "running"`, then `manage_powershell(action="kill")` → `status: "killed"`
   - `POST /token` (`grant_type=refresh_token`) → rotates refresh & access tokens cleanly
4. **Clean Temporary E2E Client**:
   - Remove ONLY the temporary E2E client & tokens from `/srv/my-windows-link/data/state.json`, keeping `cached_tools` intact and permissions `0600`, then `systemctl restart my-windows-link`.

---

## Phase 7: Final Handoff to the User

Give the user a concise handoff containing:
1. **MCP Endpoint URL**: `https://<PUBLIC_SUBDOMAIN>/mcp`
2. **TOTP Secret & `otpauth://` URI** (for importing into 1Password / Authenticator; confirm no secrets were committed).
3. **How to bind in Gemini App / Claude / Muse**: Add custom MCP server with the HTTPS URL above, click Authorize, enter the 6-digit TOTP code.
4. **Local Agent Status**: Confirm `cua-driver` and `MyWindowsLink-Agent` are both enabled for silent interactive logon autostart (`windows\agent.log` for logs).
5. **Optional Security Hardening**: Suggest adding [deploy/tailscale-acl.example.json](deploy/tailscale-acl.example.json) in the Tailscale Admin Console.

---

## Troubleshooting Reference

| Symptom | Root Cause | Solution |
| --- | --- | --- |
| TOTP succeeds on `/authorize`, server returns `302`, browser stays stuck | CSP header includes `form-action 'self'` | Never include `form-action` in `/authorize` CSP (already handled in `oauth.go`) |
| `list_windows` / screenshots see empty or isolated desktop | Started in Session 0 or non-interactive subshell | Start via `cua-driver autostart enable` and `windows\install-startup-task.ps1` (`LogonType Interactive`) |
| Black console window flashes on boot or PowerShell execution | Using CLI binary or wrapping in `pwsh.exe` | Use `dist\my-windows-link-agent.exe` (`-H=windowsgui`) directly; `proc_windows.go` sets `CREATE_NO_WINDOW` |
| Cloud AI sees text output from `get_desktop_state` but no image | Some MCP hosts (e.g. Gemini App Custom MCP) ignore `type: "image"` blocks | Expected host behavior; UIA text tree (`get_window_state`), `get_browser_state`, `parse_visual_regions`, and `run_powershell` work cleanly |
| Cloudflare `524` timeout on long shell commands | Synchronous HTTP call exceeded Cloudflare's 100s timeout | `run_powershell` caps synchronous wait at `40s` and promotes long tasks to background automatically; poll/kill via `manage_powershell` |
