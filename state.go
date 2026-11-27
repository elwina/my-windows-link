package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// OAuthClient stores a dynamically registered OAuth 2.1 client (RFC 7591).
type OAuthClient struct {
	ClientID                string    `json:"client_id"`
	ClientSecretHash        string    `json:"client_secret_hash,omitempty"`
	ClientName              string    `json:"client_name,omitempty"`
	RedirectURIs            []string  `json:"redirect_uris"`
	GrantTypes              []string  `json:"grant_types,omitempty"`
	ResponseTypes           []string  `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method"`
	CreatedAt               time.Time `json:"created_at"`
}

// TokenRecord stores an access or refresh token by its SHA-256 hash.
type TokenRecord struct {
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope,omitempty"`
	Resource  string    `json:"resource,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// PersistedState is the on-disk schema for state.json (0600 permissions).
type PersistedState struct {
	Clients              map[string]*OAuthClient `json:"clients"`
	AccessTokens         map[string]*TokenRecord `json:"access_tokens"`
	RefreshTokens        map[string]*TokenRecord `json:"refresh_tokens"`
	CachedTools          []json.RawMessage       `json:"cached_tools,omitempty"`
	CachedToolsUpdatedAt time.Time               `json:"cached_tools_updated_at,omitempty"`
}

// StateStore provides concurrency-safe access and atomic 0600 persistence for state.json.
type StateStore struct {
	mu   sync.RWMutex
	path string
	data PersistedState
}

// NewStateStore loads an existing state.json or initializes an empty store.
func NewStateStore(path string) (*StateStore, error) {
	s := &StateStore{
		path: path,
		data: PersistedState{
			Clients:       make(map[string]*OAuthClient),
			AccessTokens:  make(map[string]*TokenRecord),
			RefreshTokens: make(map[string]*TokenRecord),
		},
	}

	if path == "" {
		return s, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read state file %q: %w", path, err)
	}
	if len(raw) == 0 {
		return s, nil
	}

	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("parse state file %q: %w", path, err)
	}
	if s.data.Clients == nil {
		s.data.Clients = make(map[string]*OAuthClient)
	}
	if s.data.AccessTokens == nil {
		s.data.AccessTokens = make(map[string]*TokenRecord)
	}
	if s.data.RefreshTokens == nil {
		s.data.RefreshTokens = make(map[string]*TokenRecord)
	}

	s.pruneExpiredLocked(time.Now())
	return s, nil
}

func hashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *StateStore) pruneExpiredLocked(now time.Time) {
	for k, rec := range s.data.AccessTokens {
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			delete(s.data.AccessTokens, k)
		}
	}
	for k, rec := range s.data.RefreshTokens {
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			delete(s.data.RefreshTokens, k)
		}
	}
}

func (s *StateStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	s.pruneExpiredLocked(time.Now())

	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create state dir: %w", err)
		}
	}

	encoded, err := json.MarshalIndent(&s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}

	tmpPath := s.path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp state file: %w", err)
	}
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp state file: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace state file: %w", err)
	}
	// Ensure 0600 on POSIX systems (no-op on Windows)
	_ = os.Chmod(s.path, 0o600)
	return nil
}

// SaveClient persists a registered OAuth client.
func (s *StateStore) SaveClient(client *OAuthClient) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := *client
	cp.RedirectURIs = append([]string(nil), client.RedirectURIs...)
	cp.GrantTypes = append([]string(nil), client.GrantTypes...)
	cp.ResponseTypes = append([]string(nil), client.ResponseTypes...)
	s.data.Clients[client.ClientID] = &cp
	return s.saveLocked()
}

// GetClient retrieves a registered OAuth client by ID.
func (s *StateStore) GetClient(clientID string) (*OAuthClient, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	c, ok := s.data.Clients[clientID]
	if !ok {
		return nil, false
	}
	cp := *c
	cp.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	cp.GrantTypes = append([]string(nil), c.GrantTypes...)
	cp.ResponseTypes = append([]string(nil), c.ResponseTypes...)
	return &cp, true
}

// SaveTokens persists an access token and optional refresh token (hashed on disk).
func (s *StateStore) SaveTokens(accessToken string, accessRec TokenRecord, refreshToken string, refreshRec *TokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if accessToken != "" {
		rec := accessRec
		s.data.AccessTokens[hashSecret(accessToken)] = &rec
	}
	if refreshToken != "" && refreshRec != nil {
		rec := *refreshRec
		s.data.RefreshTokens[hashSecret(refreshToken)] = &rec
	}
	return s.saveLocked()
}

// ValidateAccessToken verifies a Bearer access token against the store.
func (s *StateStore) ValidateAccessToken(accessToken string) (*TokenRecord, bool) {
	if accessToken == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.data.AccessTokens[hashSecret(accessToken)]
	if !ok {
		return nil, false
	}
	if !rec.ExpiresAt.IsZero() && time.Now().After(rec.ExpiresAt) {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

// LookupRefreshToken finds a valid refresh token record.
func (s *StateStore) LookupRefreshToken(refreshToken string) (*TokenRecord, bool) {
	if refreshToken == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.data.RefreshTokens[hashSecret(refreshToken)]
	if !ok {
		return nil, false
	}
	if !rec.ExpiresAt.IsZero() && time.Now().After(rec.ExpiresAt) {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

// RotateRefreshToken revokes oldRefreshToken and persists new access & refresh tokens atomically.
func (s *StateStore) RotateRefreshToken(oldRefreshToken, newAccessToken string, accessRec TokenRecord, newRefreshToken string, refreshRec TokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if oldRefreshToken != "" {
		delete(s.data.RefreshTokens, hashSecret(oldRefreshToken))
	}
	aRec := accessRec
	rRec := refreshRec
	s.data.AccessTokens[hashSecret(newAccessToken)] = &aRec
	s.data.RefreshTokens[hashSecret(newRefreshToken)] = &rRec
	return s.saveLocked()
}

// SaveCachedTools persists the latest Windows-MCP tools/list result to state.json.
func (s *StateStore) SaveCachedTools(tools []json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cloned := make([]json.RawMessage, len(tools))
	for i, t := range tools {
		cloned[i] = append(json.RawMessage(nil), t...)
	}
	s.data.CachedTools = cloned
	s.data.CachedToolsUpdatedAt = time.Now().UTC()
	return s.saveLocked()
}

// GetCachedTools returns a copy of cached downstream tools and the timestamp of the last refresh.
func (s *StateStore) GetCachedTools() ([]json.RawMessage, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cloned := make([]json.RawMessage, len(s.data.CachedTools))
	for i, t := range s.data.CachedTools {
		cloned[i] = append(json.RawMessage(nil), t...)
	}
	return cloned, s.data.CachedToolsUpdatedAt
}
