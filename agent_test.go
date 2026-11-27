package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

type mockCUABackend struct {
	tools      []CUAToolMeta
	lastCalled string
	lastArgs   any
}

func (m *mockCUABackend) ListAllTools(ctx context.Context, refresh bool) ([]CUAToolMeta, error) {
	return m.tools, nil
}

func (m *mockCUABackend) GetToolMeta(ctx context.Context, name string) (CUAToolMeta, bool, error) {
	for _, t := range m.tools {
		if t.Name == name {
			return t, true, nil
		}
	}
	return CUAToolMeta{}, false, nil
}

func (m *mockCUABackend) CallTool(ctx context.Context, name string, args any) (json.RawMessage, error) {
	m.lastCalled = name
	m.lastArgs = args
	b, _ := json.Marshal(map[string]any{
		"content": []map[string]any{{"type": "text", "text": "cua ok: " + name}},
		"isError": false,
	})
	return b, nil
}

func (m *mockCUABackend) IsConnected() bool { return true }
func (m *mockCUABackend) Close()            {}

func TestPowerShellAsyncFastReturnAndKill(t *testing.T) {
	mgr := NewPowerShellManager()
	defer mgr.KillAll()

	// 1. Fast command completes synchronously within wait window
	fastCmd := "Write-Output 'hello-utf8-测试'"
	if runtime.GOOS != "windows" {
		fastCmd = "echo hello-utf8-测试"
	}
	snap, err := mgr.StartAndWait(context.Background(), fastCmd, "", 10)
	if err != nil {
		t.Fatalf("fast StartAndWait: %v", err)
	}
	if snap.Status != "completed" || snap.ExitCode == nil || *snap.ExitCode != 0 {
		t.Fatalf("expected completed exit 0, got: %+v", snap)
	}
	if !strings.Contains(snap.Stdout, "hello-utf8-测试") {
		t.Fatalf("expected UTF-8 stdout, got: %q", snap.Stdout)
	}

	// 2. Slow/stuck command returns status=running immediately when wait_seconds=1, then can be killed cleanly
	slowCmd := "Write-Output 'started'; Start-Sleep -Seconds 30; Write-Output 'never'"
	if runtime.GOOS != "windows" {
		slowCmd = "echo started; sleep 30; echo never"
	}
	runningSnap, err := mgr.StartAndWait(context.Background(), slowCmd, "", 1)
	if err != nil {
		t.Fatalf("slow StartAndWait: %v", err)
	}
	if runningSnap.Status != "running" || runningSnap.TaskID == "" {
		t.Fatalf("expected background running task, got: %+v", runningSnap)
	}

	// List shows the running task
	list := mgr.List()
	if len(list) < 2 {
		t.Fatalf("expected at least 2 tasks in list, got %d", len(list))
	}

	// Kill terminates it cleanly
	killedSnap, err := mgr.Kill(runningSnap.TaskID)
	if err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if killedSnap.Status != "killed" {
		t.Fatalf("expected status=killed, got: %+v", killedSnap)
	}

	// Ensure status stays killed on subsequent check
	time.Sleep(100 * time.Millisecond)
	afterSnap, err := mgr.GetAndWait(context.Background(), runningSnap.TaskID, 0)
	if err != nil || afterSnap.Status != "killed" {
		t.Fatalf("expected killed after wait, err=%v snap=%+v", err, afterSnap)
	}
}

func TestLocalAgentCuratedToolsAndBridge(t *testing.T) {
	mockCUA := &mockCUABackend{
		tools: []CUAToolMeta{
			{Name: "list_apps", Description: "List apps", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "list_windows", Description: "List windows", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "launch_app", Description: "Launch app", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "get_desktop_state", Description: "Desktop screenshot", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "get_window_state", Description: "Window state", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "run_steps", Description: "Batch steps", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "run_script", Description: "JS script", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "zoom", Description: "Zoom region", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "get_browser_state", Description: "Browser state", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "clipboard_read", Description: "Read clipboard", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "clipboard_write", Description: "Write clipboard", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "browser_navigate", Description: "Navigate tab", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)},
			{Name: "check_for_update", Description: "Blocked maintenance tool", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "old_tool", Description: "DEPRECATED tool", InputSchema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	cfg := &AgentConfig{
		ListenAddr:  "127.0.0.1:0",
		AuthKey:     "agent-secret-key",
		IPAllowlist: []string{"127.0.0.1", "::1"},
	}
	ps := NewPowerShellManager()
	defer ps.KillAll()

	agent := NewLocalAgent(cfg, ps, mockCUA)
	ts := httptest.NewServer(agent.Handler())
	defer ts.Close()

	// 1. Missing auth -> 401
	unauthResp, _ := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", unauthResp.StatusCode)
	}

	callAgent := func(body string) map[string]any {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer agent-secret-key")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	// 2. tools/list returns exact 14 curated local tools (2 PS + 9 direct CUA + clipboard + cua_help + cua_call)
	listOut := callAgent(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := listOut["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 14 {
		t.Fatalf("expected 14 curated local tools, got %d", len(tools))
	}

	// 3. clipboard merged tool routes to clipboard_read
	_ = callAgent(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"clipboard","arguments":{"action":"read"}}}`)
	if mockCUA.lastCalled != "clipboard_read" {
		t.Fatalf("expected clipboard_read, got %q", mockCUA.lastCalled)
	}

	// 4. cua_help inspects browser_navigate schema and excludes blocked/deprecated tools
	helpOut := callAgent(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cua_help","arguments":{"query":"browser"}}}`)
	helpText := helpOut["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(helpText, "browser_navigate") || strings.Contains(helpText, "check_for_update") || strings.Contains(helpText, "old_tool") {
		t.Fatalf("unexpected cua_help output: %s", helpText)
	}

	// 5. cua_call invokes browser_navigate
	_ = callAgent(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cua_call","arguments":{"tool":"browser_navigate","arguments":{"url":"https://example.com"}}}}`)
	if mockCUA.lastCalled != "browser_navigate" {
		t.Fatalf("expected browser_navigate, got %q", mockCUA.lastCalled)
	}

	// 6. cua_call blocks deprecated / disallowed tools
	blockedOut := callAgent(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cua_call","arguments":{"tool":"check_for_update"}}}`)
	if !blockedOut["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected blocked tool to return isError=true")
	}
}
