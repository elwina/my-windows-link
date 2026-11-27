package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

type fakeTSReader struct {
	status *TailscaleStatus
	err    error
}

func (f *fakeTSReader) GetStatus(ctx context.Context) (*TailscaleStatus, string, error) {
	return f.status, "mock", f.err
}

type fakePortChecker struct {
	err error
}

func (f *fakePortChecker) CheckTCP(ctx context.Context, host string, port int) error {
	return f.err
}

func newTestConfig(t *testing.T, statePath string, totpSecret string) *Config {
	t.Helper()
	return &Config{
		ListenAddr:          "127.0.0.1:0",
		PublicBaseURL:       "https://mcp.example.com",
		StateFile:           statePath,
		AuthTOTPSecret:      totpSecret,
		AuthMaxFailures:     5,
		AuthLockoutDuration: 15 * time.Minute,
		AccessTokenTTL:      1 * time.Hour,
		RefreshTokenTTL:     24 * time.Hour,
		AuthCodeTTL:         5 * time.Minute,
		TrustProxyHeaders:   true,
		TargetTSHost:        "my-windows-pc",
		TargetTSIP:          "100.64.0.20",
		TargetMCPPort:       8000,
		TargetMCPPath:       "/mcp",
		TargetMCPAuthKey:    "secret-internal-key",
		ProbeTimeout:        1 * time.Second,
		ToolsListTimeout:    3 * time.Second,
		ToolCallTimeout:     2 * time.Second,
	}
}

func pkcePair() (verifier, challenge string) {
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_entropy_12345"
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

var csrfRe = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)

func extractCSRF(t *testing.T, htmlBody string) string {
	t.Helper()
	m := csrfRe.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("failed to find csrf_token in authorize HTML:\n%s", htmlBody)
	}
	return m[1]
}

func TestOAuth21FullFlowAndPersistence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	totpKey, err := totp.Generate(totp.GenerateOpts{Issuer: "Test", AccountName: "owner"})
	if err != nil {
		t.Fatalf("generate totp: %v", err)
	}

	cfg := newTestConfig(t, statePath, totpKey.Secret())
	store, err := NewStateStore(statePath)
	if err != nil {
		t.Fatalf("new state store: %v", err)
	}
	prober := &Prober{
		cfg:    cfg,
		ts:     &fakeTSReader{status: &TailscaleStatus{Peer: map[string]*TailscalePeerStatus{}}},
		dialer: &fakePortChecker{},
	}

	ts := httptest.NewServer(buildHTTPHandler(cfg, store, prober))
	defer ts.Close()

	// 1. Unauthenticated /mcp -> 401 with WWW-Authenticate resource_metadata
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unauth /mcp: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	wwwAuth := resp.Header.Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, "resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"") {
		t.Fatalf("unexpected WWW-Authenticate header: %q", wwwAuth)
	}

	// 2. Discovery metadata endpoints
	resp, err = http.Get(ts.URL + "/.well-known/oauth-protected-resource")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("protected resource metadata failed: err=%v status=%v", err, resp)
	}
	var prm map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&prm)
	_ = resp.Body.Close()
	if prm["resource"] != "https://mcp.example.com/mcp" {
		t.Fatalf("unexpected resource metadata: %+v", prm)
	}

	resp, err = http.Get(ts.URL + "/.well-known/oauth-authorization-server")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("auth server metadata failed: err=%v status=%v", err, resp)
	}
	var asm map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&asm)
	_ = resp.Body.Close()
	if asm["registration_endpoint"] != "https://mcp.example.com/register" {
		t.Fatalf("unexpected auth server metadata: %+v", asm)
	}

	// 3. Dynamic Client Registration (RFC 7591) — redirect_uris returned verbatim
	redirectURI := "https://gemini.google.com/oauth/callback?foo=bar"
	regBody := `{"client_name":"Gemini App","redirect_uris":["` + redirectURI + `"],"token_endpoint_auth_method":"none"}`
	resp, err = http.Post(ts.URL+"/register", "application/json", strings.NewReader(regBody))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(b))
	}
	var regResp struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&regResp)
	_ = resp.Body.Close()
	if regResp.ClientID == "" || len(regResp.RedirectURIs) != 1 || regResp.RedirectURIs[0] != redirectURI {
		t.Fatalf("unexpected /register response: %+v", regResp)
	}

	// 4. GET /authorize -> render form & extract CSRF
	verifier, challenge := pkcePair()
	authURL := ts.URL + "/authorize?" + url.Values{
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"state":                 {"xyz-state-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	resp, err = http.Get(authURL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /authorize failed: err=%v", err)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "form-action") {
		t.Fatalf("authorize CSP must not include form-action (blocks Chromium OAuth 302 redirect): %q", csp)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	csrf := extractCSRF(t, string(htmlBytes))

	// 5. POST /authorize with valid TOTP -> 302 with code & state
	validCode, err := totp.GenerateCode(totpKey.Secret(), time.Now())
	if err != nil {
		t.Fatalf("generate totp code: %v", err)
	}

	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	form := url.Values{
		"csrf_token":            {csrf},
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"state":                 {"xyz-state-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"totp_code":             {validCode},
		"action":                {"approve"},
	}
	resp, err = noRedirectClient.PostForm(ts.URL+"/authorize", form)
	if err != nil {
		t.Fatalf("POST /authorize: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302, got %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	authCode := loc.Query().Get("code")
	if authCode == "" || loc.Query().Get("state") != "xyz-state-123" || loc.Query().Get("foo") != "bar" {
		t.Fatalf("unexpected redirect location: %s", loc.String())
	}

	// 6. POST /token with wrong PKCE verifier must fail & burn one-time code?
	// Test valid PKCE exchange first, then verify code cannot be replayed.
	tokResp, err := http.PostForm(ts.URL+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"client_id":     {regResp.ClientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	if tokResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(tokResp.Body)
		t.Fatalf("expected 200 from /token, got %d: %s", tokResp.StatusCode, string(b))
	}
	var tokenPayload struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokenPayload)
	_ = tokResp.Body.Close()
	if tokenPayload.TokenType != "Bearer" || tokenPayload.ExpiresIn != 3600 || tokenPayload.AccessToken == "" || tokenPayload.RefreshToken == "" {
		t.Fatalf("unexpected token payload: %+v", tokenPayload)
	}

	// Replay same code must fail
	replayResp, _ := http.PostForm(ts.URL+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"client_id":     {regResp.ClientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on code replay, got %d", replayResp.StatusCode)
	}

	// 7. Simulate server restart by reloading StateStore from state.json
	reloadedStore, err := NewStateStore(statePath)
	if err != nil {
		t.Fatalf("reload state store: %v", err)
	}
	ts2 := httptest.NewServer(buildHTTPHandler(cfg, reloadedStore, prober))
	defer ts2.Close()

	// Existing access_token still works after restart
	req, _ = http.NewRequest(http.MethodPost, ts2.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+tokenPayload.AccessToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on restarted server with persisted token, err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Refresh token still works after restart and rotates properly
	refResp, err := http.PostForm(ts2.URL+"/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokenPayload.RefreshToken},
		"client_id":     {regResp.ClientID},
	})
	if err != nil || refResp.StatusCode != http.StatusOK {
		t.Fatalf("refresh_token grant failed after restart: err=%v status=%v", err, refResp)
	}
	var refreshed struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(refResp.Body).Decode(&refreshed)
	_ = refResp.Body.Close()
	if refreshed.AccessToken == "" || refreshed.RefreshToken == "" || refreshed.RefreshToken == tokenPayload.RefreshToken || refreshed.TokenType != "Bearer" {
		t.Fatalf("unexpected rotated refresh payload: %+v", refreshed)
	}
}

func TestOAuthBruteForceLockout(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	cfg := newTestConfig(t, statePath, "")
	cfg.AuthPassword = "correct-horse-battery"
	cfg.AuthMaxFailures = 3
	cfg.AuthLockoutDuration = 10 * time.Minute

	store, _ := NewStateStore(statePath)
	oauth := NewOAuthServer(cfg, store)
	mux := http.NewServeMux()
	oauth.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Register client
	resp, _ := http.Post(ts.URL+"/register", "application/json", strings.NewReader(`{"redirect_uris":["https://app.example.com/cb"]}`))
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	_ = resp.Body.Close()

	_, challenge := pkcePair()
	authQuery := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://app.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}

	for attempt := 1; attempt <= 3; attempt++ {
		getResp, _ := http.Get(ts.URL + "/authorize?" + authQuery.Encode())
		body, _ := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		csrf := extractCSRF(t, string(body))

		form := url.Values{
			"csrf_token":            {csrf},
			"client_id":             {reg.ClientID},
			"redirect_uri":          {"https://app.example.com/cb"},
			"response_type":         {"code"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"password":              {"wrong-password"},
			"action":                {"approve"},
		}
		postResp, _ := http.PostForm(ts.URL+"/authorize", form)
		_ = postResp.Body.Close()
		if attempt < 3 && postResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", attempt, postResp.StatusCode)
		}
		if attempt == 3 && postResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("attempt 3: expected 429 lockout, got %d", postResp.StatusCode)
		}
	}
}

func TestMCPProxyOnlineCacheAndOfflineDegradation(t *testing.T) {
	// Mock downstream Windows-MCP server speaking Streamable HTTP with SSE response & auth-key check
	var downstreamCalls atomic.Int32
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-internal-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var rpc jsonRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		switch rpc.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "win-session-1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result": map[string]any{
					"protocolVersion": "2025-03-26",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "windows-mcp", "version": "1.0"},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			// Return SSE-wrapped JSON-RPC (matching FastMCP Streamable HTTP behavior)
			w.Header().Set("Content-Type", "text/event-stream")
			payload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "Screenshot",
							"description": "Take a Windows desktop screenshot",
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
						},
						{
							"name":        "Click",
							"description": "Click coordinates on screen",
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "integer"}}},
						},
					},
				},
			})
			_, _ = w.Write([]byte("event: message\ndata: " + string(payload) + "\n\n"))
		case "tools/call":
			downstreamCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": "screenshot captured ok"},
					},
					"isError": false,
				},
			})
		}
	}))
	defer downstream.Close()

	u, _ := url.Parse(downstream.URL)
	port, _ := strconv.Atoi(u.Port())

	statePath := filepath.Join(t.TempDir(), "state.json")
	cfg := newTestConfig(t, statePath, "")
	cfg.AuthPassword = "test"
	cfg.TargetTSIP = u.Hostname()
	cfg.TargetMCPPort = port
	cfg.TargetMCPPath = "/"

	store, _ := NewStateStore(statePath)
	// Seed valid access token
	_ = store.SaveTokens("test-bearer-token", TokenRecord{
		ClientID:  "cid",
		ExpiresAt: time.Now().Add(time.Hour),
	}, "", nil)

	tsReader := &fakeTSReader{
		status: &TailscaleStatus{
			Peer: map[string]*TailscalePeerStatus{
				"peer1": {
					HostName:     "my-windows-pc",
					OS:           "windows",
					TailscaleIPs: []string{u.Hostname()},
					Online:       true,
				},
			},
		},
	}
	portChecker := &fakePortChecker{err: nil}
	prober := &Prober{cfg: cfg, ts: tsReader, dialer: portChecker}
	gw := httptest.NewServer(buildHTTPHandler(cfg, store, prober))
	defer gw.Close()

	callMCP := func(body string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer test-bearer-token")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. Online tools/list -> returns get_pc_status + 2 Windows-MCP tools & caches them to state.json
	code, out := callMCP(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if code != http.StatusOK {
		t.Fatalf("tools/list online failed: %d", code)
	}
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("expected 3 tools (get_pc_status + 2 cached), got %d", len(tools))
	}

	// 2. Online tools/call Screenshot -> proxies to downstream
	code, out = callMCP(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"Screenshot","arguments":{}}}`)
	if code != http.StatusOK || downstreamCalls.Load() != 1 {
		t.Fatalf("expected downstream Screenshot call, code=%d calls=%d", code, downstreamCalls.Load())
	}
	res := out["result"].(map[string]any)
	if res["isError"].(bool) {
		t.Fatalf("expected isError=false on Screenshot, got %+v", res)
	}

	// 3. Simulate PC online but Windows-MCP stopped
	portChecker.err = errors.New("connection refused")
	code, out = callMCP(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_pc_status","arguments":{}}}`)
	if code != http.StatusOK {
		t.Fatalf("get_pc_status failed: %d", code)
	}
	text := out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"status": "mcp_not_running"`) {
		t.Fatalf("expected mcp_not_running status, got: %s", text)
	}

	// 4. Simulate PC offline (shutdown)
	tsReader.status.Peer["peer1"].Online = false

	// 4a. tools/list still succeeds from state.json cache!
	code, out = callMCP(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	if code != http.StatusOK {
		t.Fatalf("tools/list offline should still return 200, got %d", code)
	}
	tools = out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("expected 3 cached tools when offline, got %d", len(tools))
	}

	// 4b. tools/call Screenshot degrades gracefully (HTTP 200, friendly JSON, never calls downstream)
	code, out = callMCP(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"Screenshot","arguments":{}}}`)
	if code != http.StatusOK {
		t.Fatalf("expected HTTP 200 graceful degradation, got %d", code)
	}
	if downstreamCalls.Load() != 1 {
		t.Fatalf("downstream should not be called when PC is offline")
	}
	degradedText := out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(degradedText, `"status": "offline"`) {
		t.Fatalf("expected offline message, got: %s", degradedText)
	}
}
