package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// TailscalePeerStatus is the subset of fields returned by Tailscale LocalAPI / `tailscale status --json`.
type TailscalePeerStatus struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	OS           string   `json:"OS"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	Online       bool     `json:"Online"`
	LastSeen     string   `json:"LastSeen"`
}

// TailscaleStatus represents the top-level JSON returned by Tailscale status queries.
type TailscaleStatus struct {
	BackendState string                          `json:"BackendState"`
	Self         *TailscalePeerStatus            `json:"Self"`
	Peer         map[string]*TailscalePeerStatus `json:"Peer"`
}

// PCStatus is the structured output of the two-step on-demand Tailscale + Windows-MCP probe.
type PCStatus struct {
	Status           string `json:"status"` // "ready" | "mcp_not_running" | "offline" | "unknown"
	Online           bool   `json:"online"`
	MCPReady         bool   `json:"mcp_ready"`
	Message          string `json:"message"`
	HostName         string `json:"host_name,omitempty"`
	TailscaleIP      string `json:"tailscale_ip,omitempty"`
	OS               string `json:"os,omitempty"`
	LastSeen         string `json:"last_seen,omitempty"`
	MCPPort          int    `json:"mcp_port"`
	CachedToolsCount int    `json:"cached_tools_count,omitempty"`
	ProbeSource      string `json:"probe_source,omitempty"`
	CheckedAt        string `json:"checked_at"`
}

// TailscaleStatusReader abstracts Tailscale status lookup for unit testing.
type TailscaleStatusReader interface {
	GetStatus(ctx context.Context) (*TailscaleStatus, string, error)
}

// PortChecker abstracts TCP port reachability checks for unit testing.
type PortChecker interface {
	CheckTCP(ctx context.Context, host string, port int) error
}

// Prober performs on-demand two-step checks against the target Windows machine.
type Prober struct {
	cfg    *Config
	ts     TailscaleStatusReader
	dialer PortChecker
}

// NewProber creates a Prober using Tailscale LocalAPI (with CLI fallback) and net.Dialer.
func NewProber(cfg *Config) *Prober {
	return &Prober{
		cfg:    cfg,
		ts:     &LocalTailscaleReader{socketPath: cfg.TailscaleSocket, binPath: cfg.TailscaleBin},
		dialer: &TCPPortChecker{},
	}
}

// Probe runs the two-step on-demand check:
// 1. Millisecond-level Tailscale peer online lookup (no network wait when PC is off).
// 2. Short-timeout TCP check against Windows-MCP on the target Tailscale IP.
func (p *Prober) Probe(ctx context.Context) PCStatus {
	res := PCStatus{
		Status:      "unknown",
		HostName:    p.cfg.TargetTSHost,
		TailscaleIP: p.cfg.TargetTSIP,
		MCPPort:     p.cfg.TargetMCPPort,
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}

	tsCtx, cancelTS := context.WithTimeout(ctx, 2*time.Second)
	defer cancelTS()

	st, source, err := p.ts.GetStatus(tsCtx)
	res.ProbeSource = source
	if err != nil {
		res.Status = "unknown"
		res.Message = fmt.Sprintf("无法查询 Tailscale 本地状态：%v", err)
		return res
	}

	peer := findTargetPeer(st, p.cfg.TargetTSIP, p.cfg.TargetTSHost)
	if peer == nil {
		res.Status = "offline"
		res.Online = false
		res.Message = fmt.Sprintf("在 Tailscale 网络中未找到目标电脑（host=%q, ip=%q）。", p.cfg.TargetTSHost, p.cfg.TargetTSIP)
		return res
	}

	if peer.HostName != "" {
		res.HostName = peer.HostName
	}
	if ip := firstIPv4(peer.TailscaleIPs); ip != "" {
		res.TailscaleIP = ip
	}
	res.OS = peer.OS
	res.LastSeen = peer.LastSeen
	res.Online = peer.Online

	if !peer.Online {
		res.Status = "offline"
		res.MCPReady = false
		res.Message = "电脑当前离线或已关机（Tailscale 节点不在线）。"
		return res
	}

	targetIP := res.TailscaleIP
	if targetIP == "" {
		targetIP = p.cfg.TargetTSIP
	}
	if targetIP == "" {
		res.Status = "unknown"
		res.Message = "电脑在线但未能解析出有效的 Tailscale IP。"
		return res
	}

	// Step 2: 2-second timeout TCP reachability check for Windows-MCP
	tcpCtx, cancelTCP := context.WithTimeout(ctx, p.cfg.ProbeTimeout)
	defer cancelTCP()

	if err := p.dialer.CheckTCP(tcpCtx, targetIP, p.cfg.TargetMCPPort); err != nil {
		res.Status = "mcp_not_running"
		res.MCPReady = false
		res.Message = fmt.Sprintf("PC is online (%s), but the local My Windows Link Agent (port %d) is not running or unreachable.", targetIP, p.cfg.TargetMCPPort)
		return res
	}

	res.Status = "ready"
	res.MCPReady = true
	res.Message = fmt.Sprintf("PC is online (%s) and My Windows Link Agent (CUA Driver + PowerShell) is ready.", targetIP)
	return res
}

// TargetURL builds the downstream Streamable HTTP URL for Windows-MCP.
func (p *Prober) TargetURL(resolvedIP string) string {
	ip := resolvedIP
	if ip == "" {
		ip = p.cfg.TargetTSIP
	}
	hostPort := net.JoinHostPort(ip, strconv.Itoa(p.cfg.TargetMCPPort))
	return "http://" + hostPort + p.cfg.TargetMCPPath
}

func findTargetPeer(st *TailscaleStatus, targetIP, targetHost string) *TailscalePeerStatus {
	if st == nil {
		return nil
	}
	candidates := make([]*TailscalePeerStatus, 0, len(st.Peer)+1)
	if st.Self != nil {
		candidates = append(candidates, st.Self)
	}
	for _, peer := range st.Peer {
		if peer != nil {
			candidates = append(candidates, peer)
		}
	}

	if targetIP != "" {
		for _, c := range candidates {
			for _, ip := range c.TailscaleIPs {
				if ip == targetIP {
					return c
				}
			}
		}
	}

	if targetHost != "" {
		want := strings.ToLower(strings.TrimSuffix(targetHost, "."))
		for _, c := range candidates {
			if strings.ToLower(c.HostName) == want {
				return c
			}
			dns := strings.ToLower(strings.TrimSuffix(c.DNSName, "."))
			if dns == want || strings.HasPrefix(dns, want+".") {
				return c
			}
		}
	}
	return nil
}

func firstIPv4(ips []string) string {
	for _, raw := range ips {
		if parsed := net.ParseIP(raw); parsed != nil && parsed.To4() != nil {
			return raw
		}
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// LocalTailscaleReader queries Tailscale LocalAPI over Unix socket first, falling back to `tailscale status --json`.
type LocalTailscaleReader struct {
	socketPath string
	binPath    string
}

func (r *LocalTailscaleReader) GetStatus(ctx context.Context) (*TailscaleStatus, string, error) {
	if r.socketPath != "" {
		if st, err := r.queryLocalAPI(ctx); err == nil {
			return st, "localapi", nil
		}
	}
	st, err := r.queryCLI(ctx)
	if err != nil {
		return nil, "cli", err
	}
	return st, "cli", nil
}

func (r *LocalTailscaleReader) queryLocalAPI(ctx context.Context) (*TailscaleStatus, error) {
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", r.socketPath)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("localapi status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var st TailscaleStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, fmt.Errorf("decode localapi status: %w", err)
	}
	return &st, nil
}

func (r *LocalTailscaleReader) queryCLI(ctx context.Context) (*TailscaleStatus, error) {
	bin := r.binPath
	if bin == "" {
		bin = "tailscale"
	}
	cmd := exec.CommandContext(ctx, bin, "status", "--json")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("tailscale status --json: %w", err)
	}
	var st TailscaleStatus
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, fmt.Errorf("parse tailscale status JSON: %w", err)
	}
	return &st, nil
}

// TCPPortChecker performs a short-timeout TCP dial check.
type TCPPortChecker struct{}

func (c *TCPPortChecker) CheckTCP(ctx context.Context, host string, port int) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
