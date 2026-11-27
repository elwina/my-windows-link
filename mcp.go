package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	mcpServerName            = "my-windows-link"
	mcpServerVersion         = "1.0.0"
	defaultMCPProtocol       = "2025-03-26"
	builtinStatusToolName    = "get_pc_status"
	maxMCPRequestBodyBytes   = 10 * 1024 * 1024
	maxDownstreamResponseLen = 20 * 1024 * 1024
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// MCPGateway exposes Streamable HTTP /mcp, provides get_pc_status, caches tools/list,
// and proxies desktop automation tool calls to the Windows-MCP server over Tailscale.
type MCPGateway struct {
	cfg      *Config
	store    *StateStore
	prober   *Prober
	upstream *UpstreamMCPClient
}

// NewMCPGateway constructs an MCPGateway instance.
func NewMCPGateway(cfg *Config, store *StateStore, prober *Prober) *MCPGateway {
	return &MCPGateway{
		cfg:      cfg,
		store:    store,
		prober:   prober,
		upstream: NewUpstreamMCPClient(cfg.TargetMCPAuthKey),
	}
}

// ServeHTTP handles Streamable HTTP /mcp requests (POST, GET, DELETE).
func (g *MCPGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		g.handlePost(w, r)
	case http.MethodGet:
		// Per MCP Streamable HTTP spec, servers that do not push unsolicited server->client
		// notifications over a standalone SSE stream return 405 Method Not Allowed.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "standalone SSE stream not supported", http.StatusMethodNotAllowed)
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (g *MCPGateway) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPRequestBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "empty request body"},
		})
		return
	}

	// Support JSON-RPC batch arrays as well as single objects
	if trimmed[0] == '[' {
		var reqs []jsonRPCRequest
		if err := json.Unmarshal(trimmed, &reqs); err != nil {
			writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC batch"},
			})
			return
		}
		var resps []jsonRPCResponse
		for i := range reqs {
			if resp := g.dispatch(r.Context(), &reqs[i], w); resp != nil {
				resps = append(resps, *resp)
			}
		}
		if len(resps) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, http.StatusOK, resps)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC request"},
		})
		return
	}

	resp := g.dispatch(r.Context(), &req, w)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (g *MCPGateway) dispatch(ctx context.Context, req *jsonRPCRequest, w http.ResponseWriter) *jsonRPCResponse {
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || string(bytes.TrimSpace(req.ID)) == "null"

	switch req.Method {
	case "initialize":
		return g.handleInitialize(req, w)
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return &jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return g.handleToolsList(ctx, req)
	case "tools/call":
		return g.handleToolsCall(ctx, req)
	case "resources/list":
		return &jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"resources": []any{}}}
	case "prompts/list":
		return &jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"prompts": []any{}}}
	default:
		if isNotification {
			return nil
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &jsonRPCError{
				Code:    -32601,
				Message: fmt.Sprintf("method not found: %s", req.Method),
			},
		}
	}
}

func (g *MCPGateway) handleInitialize(req *jsonRPCRequest, w http.ResponseWriter) *jsonRPCResponse {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &params)

	proto := strings.TrimSpace(params.ProtocolVersion)
	if proto == "" {
		proto = defaultMCPProtocol
	}

	if sid, err := randomToken("mcp_sess_", 16); err == nil {
		w.Header().Set("Mcp-Session-Id", sid)
	}

	return &jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"protocolVersion": proto,
			"capabilities": map[string]any{
				"tools": map[string]any{
					"listChanged": true,
				},
			},
			"serverInfo": map[string]any{
				"name":    mcpServerName,
				"title":   "My Windows Link",
				"version": mcpServerVersion,
				"icons": []map[string]any{
					{
						"src":      g.cfg.PublicBaseURL + "/icon.png",
						"mimeType": "image/png",
						"sizes":    []string{"128x128"},
					},
				},
			},
			"instructions": "Use get_pc_status first when unsure if the remote Windows PC is awake. For shell tasks use run_powershell (fast commands return synchronously; long commands continue asynchronously in background and are managed via manage_powershell). For GUI automation use CUA Driver tools (list_windows, get_window_state, run_steps, run_script, get_desktop_state) and cua_help/cua_call for browser CDP or extra tools.",
		},
	}
}

func builtinStatusToolJSON() json.RawMessage {
	tool := map[string]any{
		"name":        builtinStatusToolName,
		"description": "Check whether the remote Windows PC is online via Tailscale and whether the local RemoteDesktopMCP Agent (CUA Driver + PowerShell) is listening and ready. Call this before starting a remote session or whenever you need to verify PC availability.",
		"inputSchema": map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
	raw, _ := json.Marshal(tool)
	return raw
}

func (g *MCPGateway) handleToolsList(ctx context.Context, req *jsonRPCRequest) *jsonRPCResponse {
	var downstreamTools []json.RawMessage

	status := g.prober.Probe(ctx)
	if status.MCPReady {
		listCtx, cancel := context.WithTimeout(ctx, g.cfg.ToolsListTimeout)
		defer cancel()

		tools, err := g.upstream.ListTools(listCtx, g.prober.TargetURL(status.TailscaleIP))
		if err != nil {
			log.Printf("[mcp] live tools/list from Windows-MCP failed (falling back to cache): %v", err)
		} else {
			downstreamTools = filterReservedToolName(tools)
			if saveErr := g.store.SaveCachedTools(downstreamTools); saveErr != nil {
				log.Printf("[mcp] failed to persist cached tools: %v", saveErr)
			}
		}
	}

	if downstreamTools == nil {
		cached, _ := g.store.GetCachedTools()
		downstreamTools = filterReservedToolName(cached)
	}

	combined := make([]json.RawMessage, 0, 1+len(downstreamTools))
	combined = append(combined, builtinStatusToolJSON())
	combined = append(combined, downstreamTools...)

	return &jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"tools": combined,
		},
	}
}

func filterReservedToolName(tools []json.RawMessage) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(tools))
	for _, raw := range tools {
		var meta struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			continue
		}
		if meta.Name == "" || meta.Name == builtinStatusToolName {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func (g *MCPGateway) handleToolsCall(ctx context.Context, req *jsonRPCRequest) *jsonRPCResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params: name is required"},
		}
	}

	if params.Name == builtinStatusToolName {
		status := g.prober.Probe(ctx)
		cached, _ := g.store.GetCachedTools()
		status.CachedToolsCount = len(cached)
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  makeTextToolResult(status, false),
		}
	}

	// On-demand check before proxying any desktop control tool (graceful degradation, never HTTP 502)
	status := g.prober.Probe(ctx)
	if !status.Online {
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: makeTextToolResult(map[string]any{
				"ok":           false,
				"status":       status.Status,
				"tool":         params.Name,
				"message":      "无法执行远程桌面操作：目标 Windows 电脑当前处于离线/关机状态，请先开机后再试。",
				"tailscale_ip": status.TailscaleIP,
				"last_seen":    status.LastSeen,
			}, true),
		}
	}
	if !status.MCPReady {
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: makeTextToolResult(map[string]any{
				"ok":           false,
				"status":       status.Status,
				"tool":         params.Name,
				"message":      status.Message,
				"tailscale_ip": status.TailscaleIP,
				"mcp_port":     status.MCPPort,
			}, true),
		}
	}

	// Enforce 45-50s timeout (default 48s) to prevent hung connections and goroutine leaks
	callCtx, cancel := context.WithTimeout(ctx, g.cfg.ToolCallTimeout)
	defer cancel()

	rawResult, err := g.upstream.CallTool(callCtx, g.prober.TargetURL(status.TailscaleIP), params.Name, params.Arguments)
	if err != nil {
		log.Printf("[mcp] downstream tools/call %q failed: %v", params.Name, err)
		errStatus := "upstream_error"
		msg := fmt.Sprintf("调用本机 Windows-MCP 工具 %q 失败：%v", params.Name, err)
		if errors.Is(err, context.DeadlineExceeded) {
			errStatus = "timeout"
			msg = fmt.Sprintf("调用本机 Windows-MCP 工具 %q 超时（已超过 %s），请稍后通过 get_pc_status 检查本机状态。", params.Name, g.cfg.ToolCallTimeout)
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: makeTextToolResult(map[string]any{
				"ok":      false,
				"status":  errStatus,
				"tool":    params.Name,
				"message": msg,
			}, true),
		}
	}

	return &jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  rawResult,
	}
}

func makeTextToolResult(payload any, isError bool) map[string]any {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(b),
			},
		},
		"isError": isError,
	}
}

// UpstreamMCPClient speaks Streamable HTTP MCP (JSON or SSE responses, stateful or stateless)
// to the Windows-MCP instance over Tailscale.
type UpstreamMCPClient struct {
	authKey    string
	httpClient *http.Client

	mu        sync.Mutex
	sessionID string
	endpoint  string
	nextID    atomic.Int64
}

func NewUpstreamMCPClient(authKey string) *UpstreamMCPClient {
	return &UpstreamMCPClient{
		authKey: authKey,
		httpClient: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        10,
				IdleConnTimeout:     60 * time.Second,
				DisableCompression:  false,
				TLSHandshakeTimeout: 5 * time.Second,
			},
		},
	}
}

func (c *UpstreamMCPClient) ListTools(ctx context.Context, endpoint string) ([]json.RawMessage, error) {
	raw, err := c.callWithSessionRetry(ctx, endpoint, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("decode upstream tools/list: %w", err)
	}
	return parsed.Tools, nil
}

func (c *UpstreamMCPClient) CallTool(ctx context.Context, endpoint, name string, args json.RawMessage) (json.RawMessage, error) {
	var argVal any = map[string]any{}
	if len(bytes.TrimSpace(args)) > 0 && string(bytes.TrimSpace(args)) != "null" {
		argVal = args
	}
	params := map[string]any{
		"name":      name,
		"arguments": argVal,
	}
	return c.callWithSessionRetry(ctx, endpoint, "tools/call", params)
}

func (c *UpstreamMCPClient) callWithSessionRetry(ctx context.Context, endpoint, method string, params any) (json.RawMessage, error) {
	sid, err := c.ensureSession(ctx, endpoint)
	if err != nil {
		return nil, err
	}

	raw, statusCode, err := c.sendRPC(ctx, endpoint, sid, method, params)
	if err == nil {
		return raw, nil
	}

	// If downstream restarted or invalidated the session, clear and re-initialize once
	if statusCode == http.StatusBadRequest || statusCode == http.StatusNotFound {
		c.resetSession(endpoint, sid)
		newSID, initErr := c.ensureSession(ctx, endpoint)
		if initErr != nil {
			return nil, fmt.Errorf("re-initialize upstream session: %w", initErr)
		}
		raw, _, retryErr := c.sendRPC(ctx, endpoint, newSID, method, params)
		return raw, retryErr
	}
	return nil, err
}

func (c *UpstreamMCPClient) ensureSession(ctx context.Context, endpoint string) (string, error) {
	c.mu.Lock()
	if c.endpoint == endpoint && c.sessionID != "" {
		sid := c.sessionID
		c.mu.Unlock()
		return sid, nil
	}
	c.mu.Unlock()

	initParams := map[string]any{
		"protocolVersion": defaultMCPProtocol,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    mcpServerName + "-proxy",
			"version": mcpServerVersion,
		},
	}

	id := c.nextID.Add(1)
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "initialize",
		"params":  initParams,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	c.applyHeaders(req, "")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("upstream initialize request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("upstream initialize HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	if _, err := parseMCPHTTPResponse(resp); err != nil {
		return "", fmt.Errorf("upstream initialize response: %w", err)
	}

	sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id"))
	if sid != "" {
		// Notify downstream that initialization completed (required by stateful MCP servers)
		notifPayload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/initialized",
		})
		nReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(notifPayload))
		if err == nil {
			c.applyHeaders(nReq, sid)
			if nResp, nErr := c.httpClient.Do(nReq); nErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(nResp.Body, 4096))
				_ = nResp.Body.Close()
			}
		}

		c.mu.Lock()
		c.endpoint = endpoint
		c.sessionID = sid
		c.mu.Unlock()
	}

	return sid, nil
}

func (c *UpstreamMCPClient) resetSession(endpoint, expectedSID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.endpoint == endpoint && c.sessionID == expectedSID {
		c.sessionID = ""
	}
}

func (c *UpstreamMCPClient) sendRPC(ctx context.Context, endpoint, sessionID, method string, params any) (json.RawMessage, int, error) {
	id := c.nextID.Add(1)
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	c.applyHeaders(req, sessionID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, resp.StatusCode, fmt.Errorf("upstream HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	rawResult, err := parseMCPHTTPResponse(resp)
	return rawResult, resp.StatusCode, err
}

func (c *UpstreamMCPClient) applyHeaders(req *http.Request, sessionID string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.authKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.authKey)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
}

type rawRPCEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

// parseMCPHTTPResponse decodes either application/json or text/event-stream Streamable HTTP responses.
func parseMCPHTTPResponse(resp *http.Response) (json.RawMessage, error) {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	limited := io.LimitReader(resp.Body, maxDownstreamResponseLen)

	if strings.Contains(ct, "text/event-stream") {
		scanner := bufio.NewScanner(limited)
		// Allow large base64 screenshot payloads (up to 16MB per SSE data line)
		scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

		var dataLines []string
		var lastEnv *rawRPCEnvelope

		flushEvent := func() {
			if len(dataLines) == 0 {
				return
			}
			joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
			dataLines = dataLines[:0]
			if joined == "" {
				return
			}
			var env rawRPCEnvelope
			if err := json.Unmarshal([]byte(joined), &env); err == nil {
				if len(env.Result) > 0 || env.Error != nil {
					cp := env
					lastEnv = &cp
				}
			}
		}

		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				flushEvent()
				continue
			}
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		flushEvent()
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("read SSE stream: %w", err)
		}
		if lastEnv == nil {
			return nil, errors.New("empty SSE response from upstream")
		}
		if lastEnv.Error != nil {
			return nil, fmt.Errorf("upstream JSON-RPC error %d: %s", lastEnv.Error.Code, lastEnv.Error.Message)
		}
		return lastEnv.Result, nil
	}

	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read upstream JSON body: %w", err)
	}
	var env rawRPCEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("parse upstream JSON body: %w", err)
	}
	if env.Error != nil {
		return nil, fmt.Errorf("upstream JSON-RPC error %d: %s", env.Error.Code, env.Error.Message)
	}
	return env.Result, nil
}
