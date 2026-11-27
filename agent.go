package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

// AgentConfig configures the local Windows execution agent (`remote-desktop-mcp agent`).
type AgentConfig struct {
	ListenAddr   string
	AuthKey      string
	IPAllowlist  []string
	CUADriverBin string
	CUASocket    string
	LogFile      string
}

// LoadAgentConfig loads local agent settings from AGENT_* (with fallback to WINDOWS_MCP_* env vars).
func LoadAgentConfig() (*AgentConfig, error) {
	if envFile := strings.TrimSpace(os.Getenv("ENV_FILE")); envFile != "" {
		if err := LoadDotEnv(envFile, true); err != nil {
			return nil, fmt.Errorf("load ENV_FILE %q: %w", envFile, err)
		}
	} else {
		_ = LoadDotEnv(".env.windows", false)
		_ = LoadDotEnv("windows/.env.windows", false)
	}

	listenAddr := strings.TrimSpace(os.Getenv("AGENT_LISTEN_ADDR"))
	if listenAddr == "" {
		host := envOrDefault("WINDOWS_MCP_HOST", "127.0.0.1")
		port := envOrDefault("WINDOWS_MCP_PORT", "8000")
		listenAddr = net.JoinHostPort(host, port)
	}

	authKey := strings.TrimSpace(os.Getenv("AGENT_AUTH_KEY"))
	if authKey == "" {
		authKey = strings.TrimSpace(os.Getenv("WINDOWS_MCP_AUTH_KEY"))
	}
	if authKey == "" {
		return nil, fmt.Errorf("AGENT_AUTH_KEY (or WINDOWS_MCP_AUTH_KEY) is required")
	}

	allowRaw := strings.TrimSpace(os.Getenv("AGENT_IP_ALLOWLIST"))
	if allowRaw == "" {
		allowRaw = strings.TrimSpace(os.Getenv("WINDOWS_MCP_IP_ALLOWLIST"))
	}
	var allowlist []string
	for _, part := range strings.Split(allowRaw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			allowlist = append(allowlist, p)
		}
	}

	defaultSock := ""
	if runtime.GOOS == "windows" {
		defaultSock = `\\.\pipe\cua-driver`
	}

	return &AgentConfig{
		ListenAddr:   listenAddr,
		AuthKey:      authKey,
		IPAllowlist:  allowlist,
		CUADriverBin: envOrDefault("CUA_DRIVER_BIN", "cua-driver"),
		CUASocket:    envOrDefault("CUA_DRIVER_SOCKET", defaultSock),
		LogFile:      strings.TrimSpace(os.Getenv("AGENT_LOG_FILE")),
	}, nil
}

// CUABackend abstracts CUAStdioClient for unit testing.
type CUABackend interface {
	ListAllTools(ctx context.Context, refresh bool) ([]CUAToolMeta, error)
	GetToolMeta(ctx context.Context, name string) (CUAToolMeta, bool, error)
	CallTool(ctx context.Context, name string, args any) (json.RawMessage, error)
	IsConnected() bool
	Close()
}

// Plan A curated surface: 9 direct CUA tools + 1 merged clipboard + 2 PowerShell + 2 CUA meta-bridge = 14 local tools
// (+ 1 gateway get_pc_status = 15 tools total exposed to Gemini App).
var directCUATools = []string{
	"list_apps",
	"list_windows",
	"launch_app",
	"get_desktop_state",
	"get_window_state",
	"run_steps",
	"run_script",
	"zoom",
	"get_browser_state",
}

var directCUAToolSet = func() map[string]bool {
	m := make(map[string]bool, len(directCUATools))
	for _, name := range directCUATools {
		m[name] = true
	}
	return m
}()

// Tools hidden from both direct listing and cua_help/cua_call (maintenance, themes, recording, deprecated).
var blockedCUATools = map[string]bool{
	"check_for_update":         true,
	"install_extension":        true,
	"set_config":               true,
	"get_config":               true,
	"set_agent_cursor_theme":   true,
	"set_agent_cursor_motion":  true,
	"set_agent_cursor_badge":   true,
	"set_agent_cursor_enabled": true,
	"get_agent_cursor_state":   true,
	"start_recording":          true,
	"stop_recording":           true,
	"get_recording_state":      true,
	"get_accessibility_tree":   true,
	"install_ffmpeg":           true,
	"replay_trajectory":        true,
	"debug_window_info":        true,
}

func isCUAToolAllowed(meta CUAToolMeta) bool {
	if blockedCUATools[meta.Name] {
		return false
	}
	if strings.Contains(strings.ToUpper(meta.Description), "DEPRECATED") {
		return false
	}
	return true
}

// LocalAgent serves Streamable HTTP /mcp on the Windows PC, combining async PowerShell
// execution with the curated CUA Driver bridge.
type LocalAgent struct {
	cfg *AgentConfig
	ps  *PowerShellManager
	cua CUABackend
}

func NewLocalAgent(cfg *AgentConfig, ps *PowerShellManager, cua CUABackend) *LocalAgent {
	return &LocalAgent{
		cfg: cfg,
		ps:  ps,
		cua: cua,
	}
}

func (a *LocalAgent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "ok",
			"mode":          "agent",
			"cua_connected": a.cua.IsConnected(),
		})
	})

	mcpHandler := http.HandlerFunc(a.serveMCP)
	mux.Handle("/mcp", a.authMiddleware(mcpHandler))
	mux.Handle("/mcp/", a.authMiddleware(mcpHandler))

	return loggingMiddleware(a.ipAllowlistMiddleware(mux))
}

func (a *LocalAgent) ipAllowlistMiddleware(next http.Handler) http.Handler {
	if len(a.cfg.IPAllowlist) == 0 {
		return next
	}
	var allowedIPs []net.IP
	var allowedNets []*net.IPNet
	for _, entry := range a.cfg.IPAllowlist {
		if _, cidr, err := net.ParseCIDR(entry); err == nil {
			allowedNets = append(allowedNets, cidr)
		} else if ip := net.ParseIP(entry); ip != nil {
			allowedIPs = append(allowedIPs, ip)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ok := false
		for _, aip := range allowedIPs {
			if aip.Equal(ip) {
				ok = true
				break
			}
		}
		if !ok {
			for _, cidr := range allowedNets {
				if cidr.Contains(ip) {
					ok = true
					break
				}
			}
		}
		if !ok {
			log.Printf("[agent] blocked non-allowlisted IP: %s", ip.String())
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *LocalAgent) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(auth, "Bearer ") && !strings.HasPrefix(auth, "bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := strings.TrimSpace(auth[len("Bearer "):])
		if subtle.ConstantTimeCompare([]byte(got), []byte(a.cfg.AuthKey)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *LocalAgent) serveMCP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		a.handlePost(w, r)
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "standalone SSE stream not supported", http.StatusMethodNotAllowed)
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *LocalAgent) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPRequestBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "failed to read body"},
		})
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "empty body"},
		})
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC"},
		})
		return
	}

	resp := a.dispatch(r.Context(), &req)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *LocalAgent) dispatch(ctx context.Context, req *jsonRPCRequest) *jsonRPCResponse {
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || string(bytes.TrimSpace(req.ID)) == "null"

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		proto := strings.TrimSpace(params.ProtocolVersion)
		if proto == "" {
			proto = defaultMCPProtocol
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
				"serverInfo":      map[string]any{"name": "my-windows-link-agent", "version": mcpServerVersion},
			},
		}
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return &jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return a.handleToolsList(ctx, req)
	case "tools/call":
		return a.handleToolsCall(ctx, req)
	default:
		if isNotification {
			return nil
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (a *LocalAgent) handleToolsList(ctx context.Context, req *jsonRPCRequest) *jsonRPCResponse {
	tools := []map[string]any{
		runPowerShellToolDef(),
		managePowerShellToolDef(),
	}

	cuaTools, err := a.cua.ListAllTools(ctx, false)
	if err != nil {
		log.Printf("[agent] failed to fetch cua-driver tools/list: %v", err)
	} else {
		byName := make(map[string]CUAToolMeta, len(cuaTools))
		var extraNames []string
		for _, t := range cuaTools {
			byName[t.Name] = t
			if !directCUAToolSet[t.Name] && t.Name != "clipboard_read" && t.Name != "clipboard_write" && isCUAToolAllowed(t) {
				extraNames = append(extraNames, t.Name)
			}
		}
		sort.Strings(extraNames)

		for _, name := range directCUATools {
			meta, ok := byName[name]
			if !ok {
				continue
			}
			tools = append(tools, map[string]any{
				"name":        meta.Name,
				"description": compactToolDescription(meta.Name, meta.Description),
				"inputSchema": meta.InputSchema,
			})
		}

		tools = append(tools, clipboardToolDef())
		tools = append(tools, cuaHelpToolDef(extraNames))
		tools = append(tools, cuaCallToolDef(extraNames))
	}

	return &jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"tools": tools,
		},
	}
}

func compactToolDescription(name, desc string) string {
	const maxDescChars = 900
	desc = strings.TrimSpace(desc)
	if len(desc) <= maxDescChars {
		return desc
	}
	cut := desc[:maxDescChars]
	if idx := strings.LastIndexAny(cut, ".\n"); idx > 400 {
		cut = cut[:idx+1]
	}
	return strings.TrimSpace(cut) + fmt.Sprintf(" (Call cua_help(tool=%q) for full usage details.)", name)
}

func (a *LocalAgent) handleToolsCall(ctx context.Context, req *jsonRPCRequest) *jsonRPCResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params"},
		}
	}

	switch params.Name {
	case "run_powershell":
		return a.callRunPowerShell(ctx, req.ID, params.Arguments)
	case "manage_powershell":
		return a.callManagePowerShell(ctx, req.ID, params.Arguments)
	case "clipboard":
		return a.callClipboard(ctx, req.ID, params.Arguments)
	case "cua_help":
		return a.callCUAHelp(ctx, req.ID, params.Arguments)
	case "cua_call":
		return a.callCUABridge(ctx, req.ID, params.Arguments)
	default:
		if !directCUAToolSet[params.Name] {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: makeTextToolResult(map[string]any{
					"ok":      false,
					"message": fmt.Sprintf("Tool %q is not a direct tool. Use cua_help / cua_call for extra CUA Driver tools.", params.Name),
				}, true),
			}
		}
		return a.proxyCUACall(ctx, req.ID, params.Name, params.Arguments)
	}
}

func (a *LocalAgent) callRunPowerShell(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonRPCResponse {
	var args struct {
		Command     string `json:"command"`
		Cwd         string `json:"cwd"`
		WaitSeconds *int   `json:"wait_seconds"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": "invalid arguments: " + err.Error()}, true)}
	}
	waitSec := defaultPSWaitSeconds
	if args.WaitSeconds != nil {
		waitSec = *args.WaitSeconds
	}
	snap, err := a.ps.StartAndWait(ctx, args.Command, args.Cwd, waitSec)
	if err != nil {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": err.Error()}, true)}
	}
	return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(snap, false)}
}

func (a *LocalAgent) callManagePowerShell(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonRPCResponse {
	var args struct {
		Action      string `json:"action"`
		TaskID      string `json:"task_id"`
		WaitSeconds *int   `json:"wait_seconds"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": "invalid arguments: " + err.Error()}, true)}
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	if action == "" {
		action = "status"
	}

	switch action {
	case "list":
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"tasks": a.ps.List()}, false)}
	case "status", "wait":
		waitSec := 0
		if action == "wait" {
			waitSec = defaultPSWaitSeconds
		}
		if args.WaitSeconds != nil {
			waitSec = *args.WaitSeconds
		}
		snap, err := a.ps.GetAndWait(ctx, args.TaskID, waitSec)
		if err != nil {
			return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": err.Error()}, true)}
		}
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(snap, false)}
	case "kill":
		snap, err := a.ps.Kill(args.TaskID)
		if err != nil {
			return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": err.Error()}, true)}
		}
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(snap, false)}
	default:
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": "action must be one of: status, wait, kill, list"}, true)}
	}
}

func (a *LocalAgent) callClipboard(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonRPCResponse {
	var args struct {
		Action      string `json:"action"`
		IncludeText *bool  `json:"include_text"`
		Text        string `json:"text"`
		ImagePath   string `json:"image_path"`
		FilePath    string `json:"file_path"`
		Session     string `json:"session"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": "invalid arguments: " + err.Error()}, true)}
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	switch action {
	case "read":
		inc := true
		if args.IncludeText != nil {
			inc = *args.IncludeText
		}
		fwd := map[string]any{"include_text": inc}
		if args.Session != "" {
			fwd["session"] = args.Session
		}
		return a.proxyCUACall(ctx, id, "clipboard_read", fwd)
	case "write":
		fwd := map[string]any{}
		if args.Text != "" {
			fwd["text"] = args.Text
		}
		if args.ImagePath != "" {
			fwd["image_path"] = args.ImagePath
		}
		if args.FilePath != "" {
			fwd["file_path"] = args.FilePath
		}
		if args.Session != "" {
			fwd["session"] = args.Session
		}
		return a.proxyCUACall(ctx, id, "clipboard_write", fwd)
	default:
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": "action must be 'read' or 'write'"}, true)}
	}
}

func (a *LocalAgent) callCUAHelp(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonRPCResponse {
	var args struct {
		Tool       string `json:"tool"`
		Query      string `json:"query"`
		GuideTopic string `json:"guide_topic"`
	}
	_ = json.Unmarshal(rawArgs, &args)

	if strings.TrimSpace(args.GuideTopic) != "" {
		return a.proxyCUACall(ctx, id, "get_guide", map[string]any{"topic": strings.TrimSpace(args.GuideTopic)})
	}

	if name := strings.TrimSpace(args.Tool); name != "" {
		meta, ok, err := a.cua.GetToolMeta(ctx, name)
		if err != nil {
			return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": err.Error()}, true)}
		}
		if !ok || !isCUAToolAllowed(meta) {
			return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": fmt.Sprintf("tool %q not found or disabled", name)}, true)}
		}
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(meta, false)}
	}

	all, err := a.cua.ListAllTools(ctx, false)
	if err != nil {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": err.Error()}, true)}
	}
	q := strings.ToLower(strings.TrimSpace(args.Query))
	type summary struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	var results []summary
	for _, t := range all {
		if !isCUAToolAllowed(t) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(t.Name), q) && !strings.Contains(strings.ToLower(t.Description), q) {
			continue
		}
		firstLine := strings.SplitN(strings.TrimSpace(t.Description), "\n", 2)[0]
		if len(firstLine) > 180 {
			firstLine = firstLine[:180] + "..."
		}
		results = append(results, summary{Name: t.Name, Description: firstLine})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })

	return &jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: makeTextToolResult(map[string]any{
			"count": len(results),
			"tools": results,
			"tip":   "Call cua_help(tool='<name>') for exact inputSchema, then cua_call(tool='<name>', arguments={...}) to invoke.",
		}, false),
	}
}

func (a *LocalAgent) callCUABridge(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonRPCResponse {
	var args struct {
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Tool) == "" {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": "tool name is required"}, true)}
	}
	name := strings.TrimSpace(args.Tool)
	meta, ok, err := a.cua.GetToolMeta(ctx, name)
	if err != nil {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": err.Error()}, true)}
	}
	if !ok || !isCUAToolAllowed(meta) {
		return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: makeTextToolResult(map[string]any{"ok": false, "error": fmt.Sprintf("CUA tool %q is not available or disabled", name)}, true)}
	}
	var callArgs any = map[string]any{}
	if len(bytes.TrimSpace(args.Arguments)) > 0 && string(bytes.TrimSpace(args.Arguments)) != "null" {
		callArgs = args.Arguments
	}
	return a.proxyCUACall(ctx, id, name, callArgs)
}

func (a *LocalAgent) proxyCUACall(ctx context.Context, id json.RawMessage, toolName string, args any) *jsonRPCResponse {
	raw, err := a.cua.CallTool(ctx, toolName, args)
	if err != nil {
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: makeTextToolResult(map[string]any{
				"ok":      false,
				"tool":    toolName,
				"message": fmt.Sprintf("CUA Driver tool %q failed: %v", toolName, err),
			}, true),
		}
	}
	return &jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  raw,
	}
}

func runPowerShellToolDef() map[string]any {
	return map[string]any{
		"name": "run_powershell",
		"description": "Execute a PowerShell command directly on the remote Windows PC (UTF-8, non-interactive). " +
			"Fast commands complete synchronously within wait_seconds (default 20s, max 40s). " +
			"Long-running commands have NO hard total timeout: if still running after wait_seconds, the command continues in the background and returns status='running' with task_id and partial output so you can poll, wait longer, or kill it via manage_powershell.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{
					"type":        "string",
					"description": "PowerShell script or command to execute.",
				},
				"cwd": map[string]any{
					"type":        "string",
					"description": "Optional working directory path on the Windows PC.",
				},
				"wait_seconds": map[string]any{
					"type":        "integer",
					"description": "Seconds to wait synchronously before returning a background task_id (default 20, min 0 for immediate async, max 40).",
					"minimum":     0,
					"maximum":     maxPSWaitSeconds,
				},
			},
			"required": []string{"command"},
		},
	}
}

func managePowerShellToolDef() map[string]any {
	return map[string]any{
		"name": "manage_powershell",
		"description": "Manage background PowerShell tasks started by run_powershell: check status/latest output ('status'), " +
			"wait up to 40s more for completion ('wait'), terminate a hung process tree ('kill'), or list all tasks ('list').",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action": map[string]any{
					"type":        "string",
					"enum":        []string{"status", "wait", "kill", "list"},
					"description": "Operation to perform (default 'status').",
				},
				"task_id": map[string]any{
					"type":        "string",
					"description": "Task ID returned by run_powershell (required for status, wait, kill).",
				},
				"wait_seconds": map[string]any{
					"type":        "integer",
					"description": "Optional extra seconds to wait when action='wait' or 'status' (0-40, default 20 for 'wait').",
					"minimum":     0,
					"maximum":     maxPSWaitSeconds,
				},
			},
			"required": []string{"action"},
		},
	}
}

func clipboardToolDef() map[string]any {
	return map[string]any{
		"name":        "clipboard",
		"description": "Read or write the Windows system clipboard (plain text, image file path, or file path) via CUA Driver.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action": map[string]any{
					"type":        "string",
					"enum":        []string{"read", "write"},
					"description": "Whether to read from or write to the clipboard.",
				},
				"include_text": map[string]any{
					"type":        "boolean",
					"description": "For action='read': include plain text content (default true).",
				},
				"text": map[string]any{
					"type":        "string",
					"description": "For action='write': plain text to place on clipboard.",
				},
				"image_path": map[string]any{
					"type":        "string",
					"description": "For action='write': absolute path to a local image file.",
				},
				"file_path": map[string]any{
					"type":        "string",
					"description": "For action='write': absolute path to a local file.",
				},
				"session": map[string]any{
					"type":        "string",
					"description": "Optional CUA session label.",
				},
			},
			"required": []string{"action"},
		},
	}
}

func cuaHelpToolDef(extraNames []string) map[string]any {
	preview := strings.Join(extraNames, ", ")
	if len(preview) > 500 {
		preview = preview[:500] + "..."
	}
	return map[string]any{
		"name": "cua_help",
		"description": "Discover extra CUA Driver tools not listed directly, inspect the full inputSchema of any CUA tool, or read a CUA guide topic (e.g. 'batching', 'browser'). " +
			"Extra tools available via cua_call include: " + preview,
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tool": map[string]any{
					"type":        "string",
					"description": "Exact CUA tool name to inspect full description and inputSchema (e.g. 'browser_prepare', 'browser_click', 'invoke_menu').",
				},
				"query": map[string]any{
					"type":        "string",
					"description": "Optional keyword to search available CUA tools (e.g. 'browser', 'window', 'session'). Omit all fields to list all tools.",
				},
				"guide_topic": map[string]any{
					"type":        "string",
					"description": "Optional CUA Driver guide topic to read (e.g. 'browser', 'batching').",
				},
			},
		},
	}
}

func cuaCallToolDef(extraNames []string) map[string]any {
	return map[string]any{
		"name": "cua_call",
		"description": "Invoke any CUA Driver tool by name (such as browser_prepare, browser_navigate, browser_click, browser_type, browser_select, browser_dialog, browser_download, bring_to_front, kill_app, invoke_menu, set_window_frame, verify_state, start_session, end_session). " +
			"Call cua_help(tool='<name>') first if you are unsure of the arguments.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tool": map[string]any{
					"type":        "string",
					"description": "Exact CUA Driver tool name to invoke.",
				},
				"arguments": map[string]any{
					"type":        "object",
					"description": "JSON arguments object matching that tool's inputSchema.",
				},
			},
			"required": []string{"tool"},
		},
	}
}

func runAgent() {
	cfg, err := LoadAgentConfig()
	if err != nil {
		log.Fatalf("[agent] configuration error: %v", err)
	}

	if cfg.LogFile != "" {
		if f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			defer f.Close()
			log.SetOutput(f)
		}
	}

	ps := NewPowerShellManager()
	cua := NewCUAStdioClient(cfg.CUADriverBin, cfg.CUASocket)
	defer cua.Close()
	defer ps.KillAll()

	// Wait up to 30s at logon for Tailscale interface IP to become bindable
	var ln net.Listener
	for attempt := 0; attempt < 30; attempt++ {
		ln, err = net.Listen("tcp", cfg.ListenAddr)
		if err == nil {
			break
		}
		log.Printf("[agent] waiting to bind %s (attempt %d/30): %v", cfg.ListenAddr, attempt+1, err)
		time.Sleep(1 * time.Second)
	}
	if err != nil {
		log.Fatalf("[agent] failed to listen on %s: %v", cfg.ListenAddr, err)
	}

	// Warm up CUA Driver connection on startup (non-fatal if daemon starts a few seconds later)
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if tools, err := cua.ListAllTools(warmCtx, true); err != nil {
		log.Printf("[agent] CUA Driver initial connect warning (will retry on demand): %v", err)
	} else {
		log.Printf("[agent] CUA Driver ready (%d raw tools discovered, exposing curated surface + bridge)", len(tools))
	}
	warmCancel()

	agent := NewLocalAgent(cfg, ps, cua)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           agent.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[agent] My Windows Link Agent listening on http://%s/mcp (allowlist=%v, cua_socket=%s)",
			cfg.ListenAddr, cfg.IPAllowlist, cfg.CUASocket)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("[agent] fatal listen error: %v", err)
	case sig := <-sigCh:
		log.Printf("[agent] received %v, shutting down gracefully...", sig)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	log.Printf("[agent] exited cleanly")
}
