package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
)

const defaultScope = "mcp:tools"

type authCodeRecord struct {
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
	Resource            string
	ExpiresAt           time.Time
}

type csrfRecord struct {
	ExpiresAt time.Time
}

type failState struct {
	Count       int
	LockedUntil time.Time
}

// OAuthServer implements single-user OAuth 2.1 for MCP clients (RFC 9728, RFC 8414, RFC 7591, PKCE S256).
type OAuthServer struct {
	cfg   *Config
	store *StateStore

	mu          sync.Mutex
	codes       map[string]*authCodeRecord
	csrfTokens  map[string]*csrfRecord
	failures    map[string]*failState
	globalFails failState
	nowFunc     func() time.Time
}

// NewOAuthServer creates a single-user OAuth 2.1 server backed by StateStore.
func NewOAuthServer(cfg *Config, store *StateStore) *OAuthServer {
	return &OAuthServer{
		cfg:        cfg,
		store:      store,
		codes:      make(map[string]*authCodeRecord),
		csrfTokens: make(map[string]*csrfRecord),
		failures:   make(map[string]*failState),
		nowFunc:    time.Now,
	}
}

func (o *OAuthServer) now() time.Time {
	if o.nowFunc != nil {
		return o.nowFunc()
	}
	return time.Now()
}

// RegisterRoutes attaches all OAuth 2.1 metadata and protocol endpoints to mux.
func (o *OAuthServer) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", o.handleProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", o.handleProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", o.handleAuthorizationServerMetadata)
	mux.HandleFunc("POST /register", o.handleRegister)
	mux.HandleFunc("GET /authorize", o.handleAuthorizeGet)
	mux.HandleFunc("POST /authorize", o.handleAuthorizePost)
	mux.HandleFunc("POST /token", o.handleToken)
}

func (o *OAuthServer) resourceMetadataURL() string {
	return o.cfg.PublicBaseURL + "/.well-known/oauth-protected-resource"
}

// RequireBearerAuth protects MCP endpoints and emits RFC 9728 WWW-Authenticate on 401.
func (o *OAuthServer) RequireBearerAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") && !strings.HasPrefix(authHeader, "bearer ") {
			o.writeUnauthorized(w, "missing bearer token")
			return
		}
		token := strings.TrimSpace(authHeader[len("Bearer "):])
		if token == "" {
			o.writeUnauthorized(w, "empty bearer token")
			return
		}
		if _, ok := o.store.ValidateAccessToken(token); !ok {
			o.writeUnauthorized(w, "invalid or expired token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (o *OAuthServer) writeUnauthorized(w http.ResponseWriter, desc string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(
		`Bearer realm="MyWindowsLink", resource_metadata="%s", error="invalid_token", error_description="%s"`,
		o.resourceMetadataURL(), desc,
	))
	writeJSON(w, http.StatusUnauthorized, map[string]string{
		"error":             "invalid_token",
		"error_description": desc,
	})
}

// 1. GET /.well-known/oauth-protected-resource (RFC 9728)
func (o *OAuthServer) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 o.cfg.PublicBaseURL + "/mcp",
		"resource_name":            "My Windows Link",
		"logo_uri":                 o.cfg.PublicBaseURL + "/icon.png",
		"authorization_servers":    []string{o.cfg.PublicBaseURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{defaultScope},
	})
}

// 2. GET /.well-known/oauth-authorization-server (RFC 8414)
func (o *OAuthServer) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                o.cfg.PublicBaseURL,
		"logo_uri":                              o.cfg.PublicBaseURL + "/icon.png",
		"authorization_endpoint":                o.cfg.PublicBaseURL + "/authorize",
		"token_endpoint":                        o.cfg.PublicBaseURL + "/token",
		"registration_endpoint":                 o.cfg.PublicBaseURL + "/register",
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{defaultScope},
	})
}

type dcrRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// 3. POST /register (RFC 7591 Dynamic Client Registration)
func (o *OAuthServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req dcrRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must contain at least one URI")
		return
	}
	for _, uri := range req.RedirectURIs {
		if !isValidRedirectURI(uri) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("invalid redirect_uri: %q", uri))
			return
		}
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	switch authMethod {
	case "none", "client_secret_post", "client_secret_basic":
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	grantTypes := req.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}
	responseTypes := req.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}

	clientID, err := randomToken("rdmcp_cid_", 16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate client_id")
		return
	}

	now := o.now().UTC()
	client := &OAuthClient{
		ClientID:                clientID,
		ClientName:              strings.TrimSpace(req.ClientName),
		RedirectURIs:            append([]string(nil), req.RedirectURIs...),
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               now,
	}

	resp := map[string]any{
		"client_id":                  client.ClientID,
		"client_id_issued_at":        now.Unix(),
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                client.GrantTypes,
		"response_types":             client.ResponseTypes,
		"token_endpoint_auth_method": client.TokenEndpointAuthMethod,
	}
	if client.ClientName != "" {
		resp["client_name"] = client.ClientName
	}

	if authMethod != "none" {
		secret, err := randomToken("rdmcp_cs_", 24)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate client_secret")
			return
		}
		client.ClientSecretHash = hashSecret(secret)
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}

	if err := o.store.SaveClient(client); err != nil {
		log.Printf("[oauth] save registered client failed: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to persist client")
		return
	}

	log.Printf("[oauth] registered client %s (%q) with %d redirect_uris", client.ClientID, client.ClientName, len(client.RedirectURIs))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

type authorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	State               string
	Scope               string
	Resource            string
	CodeChallenge       string
	CodeChallengeMethod string
}

func (o *OAuthServer) parseAndValidateAuthorizeParams(get func(string) string) (*authorizeParams, *OAuthClient, string) {
	p := &authorizeParams{
		ClientID:            strings.TrimSpace(get("client_id")),
		RedirectURI:         strings.TrimSpace(get("redirect_uri")),
		ResponseType:        strings.TrimSpace(get("response_type")),
		State:               get("state"),
		Scope:               strings.TrimSpace(get("scope")),
		Resource:            strings.TrimSpace(get("resource")),
		CodeChallenge:       strings.TrimSpace(get("code_challenge")),
		CodeChallengeMethod: strings.TrimSpace(get("code_challenge_method")),
	}
	if p.ClientID == "" {
		return nil, nil, "missing client_id"
	}
	client, ok := o.store.GetClient(p.ClientID)
	if !ok {
		return nil, nil, "unknown client_id"
	}
	if p.RedirectURI == "" || !containsString(client.RedirectURIs, p.RedirectURI) {
		return nil, nil, "redirect_uri is missing or does not match registered redirect_uris"
	}
	if p.ResponseType != "code" {
		return nil, nil, "response_type must be \"code\""
	}
	if p.CodeChallenge == "" {
		return nil, nil, "PKCE code_challenge is required by OAuth 2.1"
	}
	if p.CodeChallengeMethod != "S256" {
		return nil, nil, "PKCE code_challenge_method must be \"S256\""
	}
	if p.Scope == "" {
		p.Scope = defaultScope
	}
	return p, client, ""
}

// 4a. GET /authorize — render minimalist single-user authorization form
func (o *OAuthServer) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, client, errMsg := o.parseAndValidateAuthorizeParams(q.Get)
	if errMsg != "" {
		http.Error(w, "Invalid authorization request: "+errMsg, http.StatusBadRequest)
		return
	}

	csrf, err := o.issueCSRF()
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	var lockedMsg string
	if wait := o.checkLockout(o.clientIP(r)); wait > 0 {
		lockedMsg = fmt.Sprintf("尝试次数过多，请 %d 秒后重试。", int(wait.Seconds())+1)
	}

	o.renderAuthorizePage(w, http.StatusOK, p, client, csrf, lockedMsg)
}

// 4b. POST /authorize — verify TOTP/password with brute-force lockout, issue one-time code
func (o *OAuthServer) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}

	p, client, errMsg := o.parseAndValidateAuthorizeParams(r.PostFormValue)
	if errMsg != "" {
		http.Error(w, "Invalid authorization request: "+errMsg, http.StatusBadRequest)
		return
	}

	if !o.consumeCSRF(strings.TrimSpace(r.PostFormValue("csrf_token"))) {
		csrf, _ := o.issueCSRF()
		o.renderAuthorizePage(w, http.StatusBadRequest, p, client, csrf, "页面已过期，请重新提交。")
		return
	}

	if strings.TrimSpace(r.PostFormValue("action")) == "deny" {
		redirectWithParams(w, r, p.RedirectURI, map[string]string{
			"error":             "access_denied",
			"error_description": "user denied authorization",
			"state":             p.State,
		})
		return
	}

	ip := o.clientIP(r)
	if wait := o.checkLockout(ip); wait > 0 {
		csrf, _ := o.issueCSRF()
		o.renderAuthorizePage(w, http.StatusTooManyRequests, p, client, csrf,
			fmt.Sprintf("失败次数过多，已锁定，请 %d 秒后重试。", int(wait.Seconds())+1))
		return
	}

	totpInput := strings.ReplaceAll(strings.TrimSpace(r.PostFormValue("totp_code")), " ", "")
	passInput := r.PostFormValue("password")

	if !o.verifyOwnerCredentials(totpInput, passInput) {
		lockedWait := o.recordFailure(ip)
		csrf, _ := o.issueCSRF()
		if lockedWait > 0 {
			log.Printf("[oauth] auth locked for ip=%s (%v)", ip, lockedWait.Round(time.Second))
			o.renderAuthorizePage(w, http.StatusTooManyRequests, p, client, csrf,
				fmt.Sprintf("口令错误次数过多，已锁定 %d 分钟。", int(o.cfg.AuthLockoutDuration.Minutes())))
			return
		}
		log.Printf("[oauth] auth failed for ip=%s", ip)
		o.renderAuthorizePage(w, http.StatusUnauthorized, p, client, csrf, "验证失败，请检查动态码或口令。")
		return
	}

	o.clearFailures(ip)

	code, err := randomToken("rdmcp_code_", 24)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	o.mu.Lock()
	o.pruneMemoryLocked()
	o.codes[code] = &authCodeRecord{
		ClientID:            p.ClientID,
		RedirectURI:         p.RedirectURI,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: p.CodeChallengeMethod,
		Scope:               p.Scope,
		Resource:            p.Resource,
		ExpiresAt:           o.now().Add(o.cfg.AuthCodeTTL),
	}
	o.mu.Unlock()

	log.Printf("[oauth] issued authorization code for client=%s ip=%s", p.ClientID, ip)
	redirectWithParams(w, r, p.RedirectURI, map[string]string{
		"code":  code,
		"state": p.State,
	})
}

func (o *OAuthServer) verifyOwnerCredentials(totpCode, password string) bool {
	if o.cfg.AuthTOTPSecret != "" {
		if !totp.Validate(totpCode, o.cfg.AuthTOTPSecret) {
			return false
		}
	}
	if o.cfg.AuthPassword != "" {
		if subtle.ConstantTimeCompare([]byte(password), []byte(o.cfg.AuthPassword)) != 1 {
			return false
		}
	}
	return true
}

// 5. POST /token — exchange code + PKCE verifier or refresh_token for Bearer tokens
func (o *OAuthServer) handleToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	params, err := parseTokenRequest(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	clientID := params["client_id"]
	clientSecret := params["client_secret"]
	if basicID, basicSecret, ok := r.BasicAuth(); ok {
		if clientID == "" {
			clientID = basicID
		}
		if clientSecret == "" {
			clientSecret = basicSecret
		}
	}

	grantType := params["grant_type"]
	switch grantType {
	case "authorization_code":
		o.handleGrantAuthCode(w, clientID, clientSecret, params)
	case "refresh_token":
		o.handleGrantRefreshToken(w, clientID, clientSecret, params)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant_types: authorization_code, refresh_token")
	}
}

func (o *OAuthServer) handleGrantAuthCode(w http.ResponseWriter, clientID, clientSecret string, params map[string]string) {
	code := params["code"]
	redirectURI := params["redirect_uri"]
	codeVerifier := params["code_verifier"]
	if code == "" || codeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code and code_verifier are required")
		return
	}

	// Consume authorization code atomically (one-time use)
	o.mu.Lock()
	rec, ok := o.codes[code]
	delete(o.codes, code)
	o.mu.Unlock()

	if !ok || o.now().After(rec.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
		return
	}
	if clientID != "" && clientID != rec.ClientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	clientID = rec.ClientID

	if redirectURI != "" && redirectURI != rec.RedirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	client, ok := o.store.GetClient(clientID)
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	if !verifyClientSecret(client, clientSecret) {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client_secret")
		return
	}

	// PKCE S256 verification: base64url without trailing '=' padding
	if !verifyPKCES256(codeVerifier, rec.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier verification failed")
		return
	}

	accessToken, err := randomToken("rdmcp_at_", 32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue access token")
		return
	}
	refreshToken, err := randomToken("rdmcp_rt_", 32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue refresh token")
		return
	}

	now := o.now().UTC()
	accessRec := TokenRecord{
		ClientID:  clientID,
		Scope:     rec.Scope,
		Resource:  rec.Resource,
		CreatedAt: now,
		ExpiresAt: now.Add(o.cfg.AccessTokenTTL),
	}
	refreshRec := TokenRecord{
		ClientID:  clientID,
		Scope:     rec.Scope,
		Resource:  rec.Resource,
		CreatedAt: now,
		ExpiresAt: now.Add(o.cfg.RefreshTokenTTL),
	}

	if err := o.store.SaveTokens(accessToken, accessRec, refreshToken, &refreshRec); err != nil {
		log.Printf("[oauth] persist tokens failed: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to persist tokens")
		return
	}

	log.Printf("[oauth] issued token pair for client=%s", clientID)
	o.writeTokenResponse(w, accessToken, refreshToken, rec.Scope)
}

func (o *OAuthServer) handleGrantRefreshToken(w http.ResponseWriter, clientID, clientSecret string, params map[string]string) {
	oldRefresh := params["refresh_token"]
	if oldRefresh == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	rec, ok := o.store.LookupRefreshToken(oldRefresh)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token is invalid or expired")
		return
	}
	if clientID != "" && clientID != rec.ClientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	clientID = rec.ClientID

	client, ok := o.store.GetClient(clientID)
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	if !verifyClientSecret(client, clientSecret) {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client_secret")
		return
	}

	newAccess, err := randomToken("rdmcp_at_", 32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue access token")
		return
	}
	newRefresh, err := randomToken("rdmcp_rt_", 32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue refresh token")
		return
	}

	now := o.now().UTC()
	accessRec := TokenRecord{
		ClientID:  clientID,
		Scope:     rec.Scope,
		Resource:  rec.Resource,
		CreatedAt: now,
		ExpiresAt: now.Add(o.cfg.AccessTokenTTL),
	}
	refreshRec := TokenRecord{
		ClientID:  clientID,
		Scope:     rec.Scope,
		Resource:  rec.Resource,
		CreatedAt: now,
		ExpiresAt: now.Add(o.cfg.RefreshTokenTTL),
	}

	if err := o.store.RotateRefreshToken(oldRefresh, newAccess, accessRec, newRefresh, refreshRec); err != nil {
		log.Printf("[oauth] rotate refresh token failed: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to rotate tokens")
		return
	}

	log.Printf("[oauth] refreshed token pair for client=%s", clientID)
	o.writeTokenResponse(w, newAccess, newRefresh, rec.Scope)
}

func (o *OAuthServer) writeTokenResponse(w http.ResponseWriter, accessToken, refreshToken, scope string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	resp := map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(o.cfg.AccessTokenTTL.Seconds()),
		"refresh_token": refreshToken,
	}
	if scope != "" {
		resp["scope"] = scope
	}
	writeJSON(w, http.StatusOK, resp)
}

// verifyPKCES256 computes BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) without '=' padding.
func verifyPKCES256(verifier, expectedChallenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) == 1
}

func verifyClientSecret(client *OAuthClient, provided string) bool {
	if client.ClientSecretHash == "" {
		return true
	}
	if provided == "" {
		return false
	}
	providedHash := hashSecret(provided)
	return subtle.ConstantTimeCompare([]byte(providedHash), []byte(client.ClientSecretHash)) == 1
}

func parseTokenRequest(r *http.Request) (map[string]string, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	out := make(map[string]string)
	if strings.HasPrefix(ct, "application/json") {
		var raw map[string]any
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			return nil, fmt.Errorf("invalid JSON body")
		}
		for k, v := range raw {
			if s, ok := v.(string); ok {
				out[k] = strings.TrimSpace(s)
			}
		}
		return out, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("invalid form body")
	}
	for k, vals := range r.PostForm {
		if len(vals) > 0 {
			out[k] = strings.TrimSpace(vals[0])
		}
	}
	return out, nil
}

func (o *OAuthServer) issueCSRF() (string, error) {
	tok, err := randomToken("csrf_", 16)
	if err != nil {
		return "", err
	}
	o.mu.Lock()
	o.pruneMemoryLocked()
	o.csrfTokens[tok] = &csrfRecord{ExpiresAt: o.now().Add(15 * time.Minute)}
	o.mu.Unlock()
	return tok, nil
}

func (o *OAuthServer) consumeCSRF(tok string) bool {
	if tok == "" {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	rec, ok := o.csrfTokens[tok]
	delete(o.csrfTokens, tok)
	return ok && !o.now().After(rec.ExpiresAt)
}

func (o *OAuthServer) pruneMemoryLocked() {
	now := o.now()
	for k, v := range o.codes {
		if now.After(v.ExpiresAt) {
			delete(o.codes, k)
		}
	}
	for k, v := range o.csrfTokens {
		if now.After(v.ExpiresAt) {
			delete(o.csrfTokens, k)
		}
	}
	for ip, st := range o.failures {
		if !st.LockedUntil.IsZero() && now.After(st.LockedUntil) {
			delete(o.failures, ip)
		}
	}
}

func (o *OAuthServer) checkLockout(ip string) time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	var wait time.Duration
	if !o.globalFails.LockedUntil.IsZero() && now.Before(o.globalFails.LockedUntil) {
		wait = o.globalFails.LockedUntil.Sub(now)
	}
	if st, ok := o.failures[ip]; ok && !st.LockedUntil.IsZero() && now.Before(st.LockedUntil) {
		if d := st.LockedUntil.Sub(now); d > wait {
			wait = d
		}
	}
	return wait
}

func (o *OAuthServer) recordFailure(ip string) time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()

	st, ok := o.failures[ip]
	if !ok {
		st = &failState{}
		o.failures[ip] = st
	}
	if !st.LockedUntil.IsZero() && now.After(st.LockedUntil) {
		st.Count = 0
		st.LockedUntil = time.Time{}
	}
	st.Count++

	if !o.globalFails.LockedUntil.IsZero() && now.After(o.globalFails.LockedUntil) {
		o.globalFails.Count = 0
		o.globalFails.LockedUntil = time.Time{}
	}
	o.globalFails.Count++

	var wait time.Duration
	if st.Count >= o.cfg.AuthMaxFailures {
		st.LockedUntil = now.Add(o.cfg.AuthLockoutDuration)
		st.Count = 0
		wait = o.cfg.AuthLockoutDuration
	}
	// Global cap at 2x per-IP limit to stop distributed brute force on single-user endpoint
	if o.globalFails.Count >= o.cfg.AuthMaxFailures*2 {
		o.globalFails.LockedUntil = now.Add(o.cfg.AuthLockoutDuration)
		o.globalFails.Count = 0
		wait = o.cfg.AuthLockoutDuration
	}
	return wait
}

func (o *OAuthServer) clearFailures(ip string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.failures, ip)
	o.globalFails = failState{}
}

func (o *OAuthServer) clientIP(r *http.Request) string {
	if o.cfg.TrustProxyHeaders {
		if cfip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfip != "" {
			return cfip
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if first := strings.TrimSpace(parts[0]); first != "" {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isValidRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.Host != ""
	case "http":
		h := strings.ToLower(u.Hostname())
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	default:
		// Allow native/mobile app custom URI schemes
		return true
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func randomToken(prefix string, numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

func redirectWithParams(w http.ResponseWriter, r *http.Request, baseURI string, extra map[string]string) {
	u, err := url.Parse(baseURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, v := range extra {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

type authorizePageData struct {
	Params       *authorizeParams
	ClientLabel  string
	RedirectHost string
	CSRFToken    string
	NeedTOTP     bool
	NeedPassword bool
	ErrorMessage string
}

var authorizeHTML = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize · My Windows Link</title>
  <link rel="icon" type="image/png" href="/icon.png" />
  <style>
    :root { color-scheme: light dark; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: #0f172a; color: #e2e8f0; padding: 16px;
    }
    .card {
      width: 100%; max-width: 400px; background: #1e293b; border: 1px solid #334155;
      border-radius: 14px; padding: 24px; box-shadow: 0 20px 40px rgba(0,0,0,0.35);
    }
    .brand { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }
    .brand img { width: 40px; height: 40px; border-radius: 10px; }
    h1 { margin: 0; font-size: 20px; }
    .meta { font-size: 13px; color: #94a3b8; margin-bottom: 18px; line-height: 1.5; word-break: break-all; }
    .err {
      background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.5);
      color: #fca5a5; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 14px;
    }
    label { display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }
    input[type="text"], input[type="password"] {
      width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px;
      border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 16px;
      margin-bottom: 14px;
    }
    input:focus { outline: none; border-color: #38bdf8; }
    .actions { display: flex; gap: 10px; margin-top: 8px; }
    button {
      flex: 1; padding: 11px 14px; border-radius: 8px; border: none; font-size: 15px;
      font-weight: 600; cursor: pointer;
    }
    .primary { background: #0284c7; color: #ffffff; }
    .primary:hover { background: #0369a1; }
    .secondary { background: #334155; color: #e2e8f0; }
    .secondary:hover { background: #475569; }
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">
      <img src="/icon.png" alt="My Windows Link" />
      <h1>My Windows Link</h1>
    </div>
    <div class="meta">
      Client: <strong>{{.ClientLabel}}</strong><br/>
      Callback: <code>{{.RedirectHost}}</code><br/>
      Scope: Remote Windows Desktop &amp; PowerShell MCP
    </div>
    {{if .ErrorMessage}}<div class="err">{{.ErrorMessage}}</div>{{end}}
    <form method="POST" action="/authorize" autocomplete="off">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}" />
      <input type="hidden" name="client_id" value="{{.Params.ClientID}}" />
      <input type="hidden" name="redirect_uri" value="{{.Params.RedirectURI}}" />
      <input type="hidden" name="response_type" value="{{.Params.ResponseType}}" />
      <input type="hidden" name="state" value="{{.Params.State}}" />
      <input type="hidden" name="scope" value="{{.Params.Scope}}" />
      <input type="hidden" name="resource" value="{{.Params.Resource}}" />
      <input type="hidden" name="code_challenge" value="{{.Params.CodeChallenge}}" />
      <input type="hidden" name="code_challenge_method" value="{{.Params.CodeChallengeMethod}}" />
      {{if .NeedTOTP}}
        <label for="totp_code">TOTP 6 位动态口令</label>
        <input id="totp_code" name="totp_code" type="text" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" placeholder="000000" autofocus required />
      {{end}}
      {{if .NeedPassword}}
        <label for="password">访问口令</label>
        <input id="password" name="password" type="password" placeholder="输入预设口令" {{if not .NeedTOTP}}autofocus{{end}} required />
      {{end}}
      <div class="actions">
        <button class="secondary" type="submit" name="action" value="deny" formnovalidate>拒绝</button>
        <button class="primary" type="submit" name="action" value="approve">确认授权</button>
      </div>
    </form>
  </div>
</body>
</html>`))

func (o *OAuthServer) renderAuthorizePage(w http.ResponseWriter, status int, p *authorizeParams, client *OAuthClient, csrf, errMsg string) {
	label := client.ClientName
	if label == "" {
		label = client.ClientID
	}
	redirectHost := p.RedirectURI
	if u, err := url.Parse(p.RedirectURI); err == nil && u.Host != "" {
		redirectHost = u.Scheme + "://" + u.Host
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	// Note: Do NOT set `form-action 'self'` here — Chromium enforces CSP form-action
	// across POST->302 redirect chains, which blocks redirecting back to the OAuth client's redirect_uri.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'")
	w.WriteHeader(status)

	_ = authorizeHTML.Execute(w, authorizePageData{
		Params:       p,
		ClientLabel:  label,
		RedirectHost: redirectHost,
		CSRFToken:    csrf,
		NeedTOTP:     o.cfg.AuthTOTPSecret != "",
		NeedPassword: o.cfg.AuthPassword != "",
		ErrorMessage: errMsg,
	})
}
