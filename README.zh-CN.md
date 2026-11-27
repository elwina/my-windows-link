<div align="center">

<img src="assets/logo.png" width="96" height="96" alt="My Windows Link Logo" />

# My Windows Link

**让云端 AI（Google Gemini、Claude、Muse、ChatGPT 及任意 OAuth 2.1 MCP 客户端）安全、静默、零心跳地远程连接你的 Windows 电脑。**

[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-6366F1)](https://modelcontextprotocol.io/)
[![OAuth 2.1 + PKCE](https://img.shields.io/badge/OAuth%202.1-PKCE%20S256%20%2B%20TOTP-10B981)](#为什么做-my-windows-link)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | 简体中文 | [🤖 AI Agent 自动安装剧本](AGENT_INSTALL.md)

</div>

---

## 🤖 让你的 AI Agent 机器人自动安装（推荐）

本项目内置了一份专门写给 AI 机器人阅读执行的部署剧本 **[AGENT_INSTALL.md](AGENT_INSTALL.md)**。
无论你在用 **Antigravity**、**Claude Code**、**Codex** 还是 **Gemini CLI**，直接把下面这段话发给它即可自动完成服务端部署、本机 CUA Driver 对接、无黑框开机自启与全链路验收：

```text
请阅读 https://raw.githubusercontent.com/elwina/my-windows-link/main/AGENT_INSTALL.md ，严格按里面的分阶段剧本帮我完成编译、VPS 网关部署、本机 CUA Driver 与无黑框自启配置，并跑完公网端到端验证。开始前先向我确认我的 VPS SSH 地址、公网子域名和 Tailscale IP。
```

---

## 为什么做 My Windows Link？

把个人 Windows 电脑通过 MCP 接入云端 AI（尤其是 **Google Gemini App 自定义应用**）有三大痛点：
1. **严格的 OAuth 2.1 认证门槛**：强制要求可信 CA 签发的 HTTPS，并完整支持 `RFC 9728`、`RFC 8414`、`RFC 7591` 动态客户端注册、`PKCE S256` 以及 `Bearer` 令牌刷新。
2. **家用电脑会关机**：普通直连方案在电脑离线时会导致云端客户端初始化报错或丢失工具列表。
3. **传统远程 GUI 体验割裂**：抢物理鼠标与焦点、弹黑框、长命令卡死或触发 Cloudflare 524 超时。

**My Windows Link** 用一份极轻量的 Go 代码（VPS 端常驻内存仅约 **2.6 MB**）编译出双端单二进制，一站式解决全部问题：

- **内置单用户 OAuth 2.1**：无需自建 Keycloak/Authentik。原生支持动态注册（`POST /register`）、PKCE `S256`、6 位 TOTP 动态口令（1Password / 各类验证器）、防爆破锁定（输错 5 次锁定 15 分钟），并将客户端与令牌哈希持久化至 `state.json`（`0600`），VPS 重启不掉线。
- **Tailscale 按需两步探针（零闲置心跳）**：无需常驻 WebSocket。AI 发起调用时，VPS 毫秒级读取本地 `tailscaled.sock` 判断电脑是否开机；电脑离线时，仍能从 `state.json` 返回缓存工具列表，并对操控请求优雅返回友好 JSON 提示，绝不向公网抛 502。
- **集成 [CUA Driver](https://github.com/trycua/cua) 后台无感操控**：通过 UIA 与浏览器 CDP 在后台操控软件和网页，**不抢焦点、不劫持物理鼠标**。将 CUA Driver 原生 63 个工具（214 KB Schema）精简为 **15 个精选工具（约 29 KB，瘦身 87%）**，并通过 `cua_help` + `cua_call` 元桥接 100% 保留浏览器 CDP 及长尾工具。
- **同步快返 + 自动转异步 PowerShell（无任务总时长上限）**：`run_powershell` 默认同步等 20 秒（上限 40 秒），短命令一次返回；长任务或卡死命令自动转后台并返回 `task_id` 与实时输出，永不触发 Cloudflare 524 或 MCP 超时，配合 `manage_powershell` 随时查进度或一键强杀整个进程树（`taskkill /T /F`）。
- **Windows 真·无黑框静默开机自启**：采用 `-H=windowsgui` 编译无控制台窗口二进制，并对所有子进程（`cua-driver`、`pwsh`、`taskkill`）设置 `CREATE_NO_WINDOW`，通过交互式用户登录计划任务自启——开机零闪框、后台跑命令不弹窗、彻底避开 Session 0 黑屏。

---

## 架构图

```mermaid
flowchart LR
    AI["云端 AI 客户端<br/>（Gemini / Claude / Muse / 自定义 MCP）"]
    Edge["公网 HTTPS 入口<br/>（Caddy 或 Cloudflare Proxied）"]
    VPS["Linux VPS（约 3 MB 内存）<br/>my-windows-link serve<br/>• 单用户 OAuth 2.1 + TOTP<br/>• state.json 持久化与工具缓存<br/>• Tailscale LocalAPI 按需探针"]
    PC["Windows 电脑（Tailscale 私网 IP）<br/>my-windows-link-agent.exe agent<br/>• Bearer 鉴权 + VPS IP 白名单<br/>• 异步 PowerShell 任务执行器<br/>• CUA Driver 精选 stdio 桥接"]
    CUA["cua-driver serve<br/>（\\\\.\\pipe\\cua-driver）<br/>后台 UIA 与浏览器 CDP"]

    AI -- "HTTPS /mcp<br/>OAuth 2.1 Bearer" --> Edge
    Edge --> VPS
    VPS -- "Tailscale 私有网络<br/>按需探针与代理" --> PC
    PC -- "Named Pipe" --> CUA
```

---

## 暴露的 15 个精炼 MCP 工具

| 分类 | 工具名 | 说明 |
| --- | --- | --- |
| **状态与命令 (3)** | `get_pc_status` | 毫秒级探测电脑 Tailscale 在线状态与本机 Agent 就绪状态 |
| | `run_powershell` | UTF-8 PowerShell 执行：短命令同步快返（默认 20s，上限 40s），长任务自动转异步后台且无总时长上限 |
| | `manage_powershell` | 管理后台任务：`status` / `wait` / `list` / `kill`（终止整个进程树） |
| **桌面感知 (4)** | `list_apps` | 列出运行中及已安装的 Windows 应用和 `pid` |
| | `list_windows` | 列出所有顶层窗口与 `window_id` |
| | `get_desktop_state` | 全屏桌面截屏 |
| | `get_window_state` | 获取目标窗口紧凑 UIA 树与截图（支持 `since:"latest"` 增量 diff 与 `query` 过滤） |
| **桌面操控 (4)** | `launch_app` | 后台静默启动应用（`SW_SHOWNOACTIVATE`），不抢焦点 |
| | `run_steps` | 一次调用执行 1–64 步点击/输入/快捷键/滚动/等待断言并返回界面变化 |
| | `run_script` | 一次调用执行沙箱 JS 自动化循环/条件分支脚本 |
| | `zoom` | 对窗口局部区域做原分辨率放大查看 |
| **剪贴板与浏览器 (2)** | `clipboard` | 统一读写 Windows 剪贴板（文本、图片或文件路径） |
| | `get_browser_state` | 绑定浏览器标签页并通过 CDP 读取语义/DOM 结构 |
| **CUA 万能桥接 (2)** | `cua_help` | 搜索其余所有 CUA 工具（全套 `browser_*` CDP 工具、`invoke_menu`、`set_window_frame`、`bring_to_front`、`kill_app`、`verify_state` 等）或查询完整 Schema 与指南 |
| | `cua_call` | 按工具名调用任意允许的 CUA Driver 工具，自动屏蔽废弃/录屏/光标皮肤/更新工具 |

---

## 手动部署概览

完整步骤（含 VPS `443` 端口被占用时的 Cloudflare Origin Rule `:8443` 零冲突方案）请直接参阅 [AGENT_INSTALL.md](AGENT_INSTALL.md)。

- **方式一（推荐，免装 Go）**：直接前往 **[GitHub Releases](https://github.com/elwina/my-windows-link/releases/latest)** 下载由 GitHub Actions 公开构建并附带 `SHA256SUMS.txt` 与 SLSA 溯源签名的预编译二进制（支持 Linux `amd64`/`arm64`、Windows CLI 与 Windows 无黑框静默版 Agent）。
- **方式二（源码编译，需 Go 1.22+）**：

```powershell
# 1. 测试并编译双端二进制
go test -v ./...
.\build.ps1 -Target all

# 2. 生成 TOTP 动态口令密钥与内网共享 Bearer 密钥（切勿提交至 Git）
.\dist\my-windows-link.exe gen-totp --account owner
.\dist\my-windows-link.exe gen-secret

# 3. 本机安装 CUA Driver 自启与静默无黑框 Windows Agent
cua-driver autostart enable
.\windows\install-startup-task.ps1
Start-ScheduledTask -TaskName "MyWindowsLink-Agent"
```

配套模板文件：
- VPS：[deploy/.env.example](deploy/.env.example)、[deploy/systemd/my-windows-link.service](deploy/systemd/my-windows-link.service)、[deploy/caddy/Caddyfile.example](deploy/caddy/Caddyfile.example)、[deploy/tailscale-acl.example.json](deploy/tailscale-acl.example.json)
- Windows：[windows/.env.windows.example](windows/.env.windows.example)、[windows/install-startup-task.ps1](windows/install-startup-task.ps1)、[windows/uninstall-startup-task.ps1](windows/uninstall-startup-task.ps1)

## 开源协议

[MIT](LICENSE)
