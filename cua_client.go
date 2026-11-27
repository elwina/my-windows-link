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
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	cuaMaxLineBytes = 32 * 1024 * 1024 // 32 MiB to accommodate full-res PNG base64 screenshots
)

// CUAToolMeta is a parsed MCP tool definition returned by `cua-driver mcp`.
type CUAToolMeta struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// CUAStdioClient manages a persistent stdio MCP session to `cua-driver mcp --socket <pipe>`,
// reconnecting automatically if the child process exits.
type CUAStdioClient struct {
	binPath    string
	socketPath string

	mu          sync.Mutex
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	pending     map[int64]chan cuaRPCResult
	closed      bool
	connected   bool
	cachedTools []CUAToolMeta
	toolIndex   map[string]CUAToolMeta
	nextID      atomic.Int64
}

type cuaRPCResult struct {
	result json.RawMessage
	rpcErr *jsonRPCError
	ioErr  error
}

// NewCUAStdioClient constructs a client targeting the local Cua Driver daemon socket/pipe.
func NewCUAStdioClient(binPath, socketPath string) *CUAStdioClient {
	if strings.TrimSpace(binPath) == "" {
		binPath = "cua-driver"
	}
	return &CUAStdioClient{
		binPath:    binPath,
		socketPath: strings.TrimSpace(socketPath),
		pending:    make(map[int64]chan cuaRPCResult),
		toolIndex:  make(map[string]CUAToolMeta),
	}
}

// IsConnected reports whether the stdio bridge to cua-driver is currently up.
func (c *CUAStdioClient) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

// Close shuts down the underlying `cua-driver mcp` child process cleanly.
func (c *CUAStdioClient) Close() {
	c.mu.Lock()
	c.closed = true
	stdin := c.stdin
	cmd := c.cmd
	c.stdin = nil
	c.cmd = nil
	c.connected = false
	c.failAllPendingLocked(errors.New("cua-driver client closed"))
	c.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	if cmd != nil && cmd.Process != nil {
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
		}
	}
}

// ListAllTools returns all tools exposed by cua-driver, fetching and caching on first use or when refresh=true.
func (c *CUAStdioClient) ListAllTools(ctx context.Context, refresh bool) ([]CUAToolMeta, error) {
	if !refresh {
		c.mu.Lock()
		if len(c.cachedTools) > 0 {
			cp := append([]CUAToolMeta(nil), c.cachedTools...)
			c.mu.Unlock()
			return cp, nil
		}
		c.mu.Unlock()
	}

	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []CUAToolMeta `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse cua-driver tools/list: %w", err)
	}

	idx := make(map[string]CUAToolMeta, len(parsed.Tools))
	for _, t := range parsed.Tools {
		idx[t.Name] = t
	}

	c.mu.Lock()
	c.cachedTools = parsed.Tools
	c.toolIndex = idx
	cp := append([]CUAToolMeta(nil), c.cachedTools...)
	c.mu.Unlock()
	return cp, nil
}

// GetToolMeta looks up a single tool's metadata from the cua-driver catalog.
func (c *CUAStdioClient) GetToolMeta(ctx context.Context, name string) (CUAToolMeta, bool, error) {
	if _, err := c.ListAllTools(ctx, false); err != nil {
		return CUAToolMeta{}, false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.toolIndex[name]
	return t, ok, nil
}

// CallTool invokes a named Cua Driver MCP tool and returns its raw JSON result payload.
func (c *CUAStdioClient) CallTool(ctx context.Context, name string, args any) (json.RawMessage, error) {
	if args == nil {
		args = map[string]any{}
	}
	return c.call(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
}

func (c *CUAStdioClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	raw, err := c.callOnce(ctx, method, params)
	if err == nil {
		return raw, nil
	}
	// Retry once if the child stdio pipe broke (e.g. daemon restarted)
	if errors.Is(err, errCUADisconnected) {
		return c.callOnce(ctx, method, params)
	}
	return nil, err
}

var errCUADisconnected = errors.New("cua-driver stdio disconnected")

func (c *CUAStdioClient) callOnce(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := c.ensureConnected(ctx); err != nil {
		return nil, err
	}

	id := c.nextID.Add(1)
	ch := make(chan cuaRPCResult, 1)

	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	c.mu.Lock()
	if !c.connected || c.stdin == nil {
		c.mu.Unlock()
		return nil, errCUADisconnected
	}
	c.pending[id] = ch
	_, writeErr := c.stdin.Write(payload)
	if writeErr != nil {
		delete(c.pending, id)
		c.connected = false
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: write stdin: %v", errCUADisconnected, writeErr)
	}
	c.mu.Unlock()

	select {
	case res := <-ch:
		if res.ioErr != nil {
			return nil, fmt.Errorf("%w: %v", errCUADisconnected, res.ioErr)
		}
		if res.rpcErr != nil {
			return nil, fmt.Errorf("cua-driver RPC error %d: %s", res.rpcErr.Code, res.rpcErr.Message)
		}
		return res.result, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (c *CUAStdioClient) ensureConnected(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("cua-driver client closed")
	}
	if c.connected && c.stdin != nil {
		c.mu.Unlock()
		return nil
	}

	args := []string{"mcp"}
	if c.socketPath != "" {
		args = append(args, "--socket", c.socketPath)
	}

	cmd := exec.Command(c.binPath, args...)
	hideChildWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("cua-driver stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		c.mu.Unlock()
		return fmt.Errorf("cua-driver stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		c.mu.Unlock()
		return fmt.Errorf("cua-driver stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		c.mu.Unlock()
		return fmt.Errorf("start %q %v: %w", c.binPath, args, err)
	}

	c.cmd = cmd
	c.stdin = stdin
	c.connected = true

	// Handshake initialize synchronously before releasing lock
	initID := c.nextID.Add(1)
	initCh := make(chan cuaRPCResult, 1)
	c.pending[initID] = initCh

	go c.readLoop(cmd, stdout)
	go c.drainStderr(stderr)

	initPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      initID,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": defaultMCPProtocol,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    mcpServerName + "-agent",
				"version": mcpServerVersion,
			},
		},
	})
	initPayload = append(initPayload, '\n')
	if _, err := stdin.Write(initPayload); err != nil {
		delete(c.pending, initID)
		c.connected = false
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		c.mu.Unlock()
		return fmt.Errorf("cua-driver initialize write: %w", err)
	}
	c.mu.Unlock()

	initCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	select {
	case res := <-initCh:
		if res.ioErr != nil {
			return fmt.Errorf("cua-driver initialize failed: %w", res.ioErr)
		}
		if res.rpcErr != nil {
			return fmt.Errorf("cua-driver initialize error %d: %s", res.rpcErr.Code, res.rpcErr.Message)
		}
	case <-initCtx.Done():
		c.mu.Lock()
		delete(c.pending, initID)
		c.mu.Unlock()
		return fmt.Errorf("cua-driver initialize timeout: %w", initCtx.Err())
	}

	// Send notifications/initialized
	notif, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	notif = append(notif, '\n')

	c.mu.Lock()
	if c.connected && c.stdin != nil {
		_, _ = c.stdin.Write(notif)
	}
	c.mu.Unlock()

	log.Printf("[cua] connected to %s %v (pid=%d)", c.binPath, args, cmd.Process.Pid)
	return nil
}

func (c *CUAStdioClient) readLoop(cmd *exec.Cmd, stdout io.Reader) {
	reader := bufio.NewReaderSize(stdout, 64*1024)
	var readErr error

	for {
		line, err := readBoundedLine(reader, cuaMaxLineBytes)
		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			break
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		var env struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *jsonRPCError   `json:"error"`
		}
		if err := json.Unmarshal(line, &env); err != nil {
			continue
		}
		if len(bytes.TrimSpace(env.ID)) == 0 || string(bytes.TrimSpace(env.ID)) == "null" {
			continue
		}
		var id int64
		if err := json.Unmarshal(env.ID, &id); err != nil {
			continue
		}

		c.mu.Lock()
		ch, ok := c.pending[id]
		if ok {
			delete(c.pending, id)
		}
		c.mu.Unlock()

		if ok {
			ch <- cuaRPCResult{result: env.Result, rpcErr: env.Error}
		}
	}

	_ = cmd.Wait()
	if readErr == nil {
		readErr = errors.New("cua-driver process exited")
	}

	c.mu.Lock()
	if c.cmd == cmd {
		c.connected = false
		c.stdin = nil
		c.cmd = nil
		c.failAllPendingLocked(readErr)
	}
	c.mu.Unlock()
	log.Printf("[cua] stdio bridge closed: %v", readErr)
}

func (c *CUAStdioClient) drainStderr(stderr io.Reader) {
	sc := bufio.NewScanner(stderr)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			log.Printf("[cua-stderr] %s", line)
		}
	}
}

func (c *CUAStdioClient) failAllPendingLocked(err error) {
	for id, ch := range c.pending {
		ch <- cuaRPCResult{ioErr: err}
		delete(c.pending, id)
	}
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		out = append(out, frag...)
		if len(out) > maxBytes {
			return nil, fmt.Errorf("line exceeded %d bytes", maxBytes)
		}
		if !isPrefix {
			return out, nil
		}
	}
}
