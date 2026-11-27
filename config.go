package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime configuration for the RemoteDesktopMCP gateway.
type Config struct {
	ListenAddr    string
	PublicBaseURL string
	StateFile     string
	TLSCertFile   string
	TLSKeyFile    string

	// Single-user OAuth 2.1 credentials (stored in .env with 0600 permissions)
	AuthTOTPSecret      string
	AuthPassword        string
	AuthMaxFailures     int
	AuthLockoutDuration time.Duration
	AccessTokenTTL      time.Duration
	RefreshTokenTTL     time.Duration
	AuthCodeTTL         time.Duration
	TrustProxyHeaders   bool

	// Tailscale & downstream Windows-MCP target
	TargetTSHost     string
	TargetTSIP       string
	TargetMCPPort    int
	TargetMCPPath    string
	TargetMCPAuthKey string
	TailscaleSocket  string
	TailscaleBin     string

	// Timeouts
	ProbeTimeout     time.Duration
	ToolsListTimeout time.Duration
	ToolCallTimeout  time.Duration
}

// LoadDotEnv reads key=value pairs from path into the process environment without
// overwriting variables that are already set. Missing file is ignored unless explicit.
func LoadDotEnv(path string, required bool) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			return fmt.Errorf("%s:%d: invalid env line", path, lineNum)
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
	return scanner.Err()
}

// LoadConfig builds and validates Config from environment variables.
func LoadConfig() (*Config, error) {
	if envFile := strings.TrimSpace(os.Getenv("ENV_FILE")); envFile != "" {
		if err := LoadDotEnv(envFile, true); err != nil {
			return nil, fmt.Errorf("load ENV_FILE %q: %w", envFile, err)
		}
	} else {
		if err := LoadDotEnv(".env", false); err != nil {
			return nil, fmt.Errorf("load .env: %w", err)
		}
	}

	cfg := &Config{
		ListenAddr:          envOrDefault("LISTEN_ADDR", "127.0.0.1:8080"),
		PublicBaseURL:       strings.TrimRight(strings.TrimSpace(os.Getenv("PUBLIC_BASE_URL")), "/"),
		StateFile:           envOrDefault("STATE_FILE", "state.json"),
		TLSCertFile:         strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		TLSKeyFile:          strings.TrimSpace(os.Getenv("TLS_KEY_FILE")),
		AuthTOTPSecret:      strings.TrimSpace(os.Getenv("AUTH_TOTP_SECRET")),
		AuthPassword:        os.Getenv("AUTH_PASSWORD"),
		AuthMaxFailures:     envIntOrDefault("AUTH_MAX_FAILURES", 5),
		AuthLockoutDuration: envDurationOrDefault("AUTH_LOCKOUT_DURATION", 15*time.Minute),
		AccessTokenTTL:      envDurationOrDefault("ACCESS_TOKEN_TTL", 1*time.Hour),
		RefreshTokenTTL:     envDurationOrDefault("REFRESH_TOKEN_TTL", 30*24*time.Hour),
		AuthCodeTTL:         envDurationOrDefault("AUTH_CODE_TTL", 5*time.Minute),
		TrustProxyHeaders:   envBoolOrDefault("TRUST_PROXY_HEADERS", true),
		TargetTSHost:        strings.TrimSpace(os.Getenv("TARGET_TS_HOST")),
		TargetTSIP:          strings.TrimSpace(os.Getenv("TARGET_TS_IP")),
		TargetMCPPort:       envIntOrDefault("TARGET_MCP_PORT", 8000),
		TargetMCPPath:       normalizePath(envOrDefault("TARGET_MCP_PATH", "/mcp")),
		TargetMCPAuthKey:    strings.TrimSpace(os.Getenv("TARGET_MCP_AUTH_KEY")),
		TailscaleSocket:     envOrDefault("TAILSCALE_SOCKET", "/var/run/tailscale/tailscaled.sock"),
		TailscaleBin:        envOrDefault("TAILSCALE_BIN", "tailscale"),
		ProbeTimeout:        envDurationOrDefault("PROBE_TIMEOUT", 2*time.Second),
		ToolsListTimeout:    envDurationOrDefault("TOOLS_LIST_TIMEOUT", 10*time.Second),
		ToolCallTimeout:     envDurationOrDefault("TOOL_CALL_TIMEOUT", 55*time.Second),
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks required configuration fields and safe boundaries.
func (c *Config) Validate() error {
	if c.PublicBaseURL == "" {
		return errors.New("PUBLIC_BASE_URL is required (e.g. https://mcp.yourdomain.com)")
	}
	u, err := url.Parse(c.PublicBaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("PUBLIC_BASE_URL must be a valid http(s) URL, got %q", c.PublicBaseURL)
	}
	if c.AuthTOTPSecret == "" && c.AuthPassword == "" {
		return errors.New("at least one of AUTH_TOTP_SECRET or AUTH_PASSWORD must be configured")
	}
	if c.TargetTSHost == "" && c.TargetTSIP == "" {
		return errors.New("at least one of TARGET_TS_HOST or TARGET_TS_IP must be configured")
	}
	if c.TargetMCPPort <= 0 || c.TargetMCPPort > 65535 {
		return fmt.Errorf("TARGET_MCP_PORT out of range: %d", c.TargetMCPPort)
	}
	if c.AuthMaxFailures <= 0 {
		c.AuthMaxFailures = 5
	}
	if c.AuthLockoutDuration <= 0 {
		c.AuthLockoutDuration = 15 * time.Minute
	}
	if c.ToolCallTimeout <= 0 {
		c.ToolCallTimeout = 48 * time.Second
	}
	return nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envIntOrDefault(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envDurationOrDefault(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

func envBoolOrDefault(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/mcp"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}
