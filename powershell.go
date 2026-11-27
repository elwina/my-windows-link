package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	defaultPSWaitSeconds   = 20
	maxPSWaitSeconds       = 40
	maxTaskBufferBytes     = 256 * 1024 // keep last 256 KiB per stream in memory
	defaultReturnOutputMax = 64 * 1024  // cap single MCP response stream slice at 64 KiB
	maxRetainedFinished    = 50
)

// cappedTailBuffer stores up to maxBytes of the most recent output written to it.
type cappedTailBuffer struct {
	mu        sync.Mutex
	maxBytes  int
	buf       []byte
	truncated bool
	total     int64
}

func newCappedTailBuffer(maxBytes int) *cappedTailBuffer {
	return &cappedTailBuffer{maxBytes: maxBytes}
}

func (b *cappedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	if len(p) >= b.maxBytes {
		b.buf = append(b.buf[:0], p[len(p)-b.maxBytes:]...)
		b.truncated = true
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.maxBytes {
		excess := len(b.buf) - b.maxBytes
		b.buf = append([]byte(nil), b.buf[excess:]...)
		b.truncated = true
	}
	return len(p), nil
}

func (b *cappedTailBuffer) Snapshot(maxReturn int) (string, bool, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.buf
	trunc := b.truncated
	if maxReturn > 0 && len(out) > maxReturn {
		out = out[len(out)-maxReturn:]
		trunc = true
	}
	return string(out), trunc, b.total
}

// PowerShellTask tracks one running or completed PowerShell execution with no hard wall-time cap.
type PowerShellTask struct {
	ID        string
	Command   string
	Cwd       string
	Shell     string
	PID       int
	StartedAt time.Time

	cmd    *exec.Cmd
	stdout *cappedTailBuffer
	stderr *cappedTailBuffer
	done   chan struct{}

	mu         sync.RWMutex
	status     string // "running" | "completed" | "failed" | "killed"
	exitCode   *int
	finishedAt time.Time
	runErr     string
}

// PowerShellTaskSnapshot is the JSON payload returned to MCP callers.
type PowerShellTaskSnapshot struct {
	TaskID          string  `json:"task_id"`
	Status          string  `json:"status"`
	PID             int     `json:"pid,omitempty"`
	ExitCode        *int    `json:"exit_code,omitempty"`
	Command         string  `json:"command"`
	Cwd             string  `json:"cwd,omitempty"`
	Shell           string  `json:"shell,omitempty"`
	StartedAt       string  `json:"started_at"`
	FinishedAt      string  `json:"finished_at,omitempty"`
	ElapsedSeconds  float64 `json:"elapsed_seconds"`
	Stdout          string  `json:"stdout,omitempty"`
	Stderr          string  `json:"stderr,omitempty"`
	StdoutTruncated bool    `json:"stdout_truncated,omitempty"`
	StderrTruncated bool    `json:"stderr_truncated,omitempty"`
	StdoutBytes     int64   `json:"stdout_bytes,omitempty"`
	StderrBytes     int64   `json:"stderr_bytes,omitempty"`
	Error           string  `json:"error,omitempty"`
	Message         string  `json:"message,omitempty"`
}

// PowerShellManager starts, monitors, and kills background PowerShell tasks.
type PowerShellManager struct {
	mu       sync.RWMutex
	tasks    map[string]*PowerShellTask
	shellBin string
}

// NewPowerShellManager creates a manager preferring pwsh (PowerShell 7) with powershell.exe fallback.
func NewPowerShellManager() *PowerShellManager {
	shell := detectPowerShellBinary()
	return &PowerShellManager{
		tasks:    make(map[string]*PowerShellTask),
		shellBin: shell,
	}
}

func detectPowerShellBinary() string {
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("pwsh.exe"); err == nil {
			return p
		}
		if p, err := exec.LookPath("pwsh"); err == nil {
			return p
		}
		if p, err := exec.LookPath("powershell.exe"); err == nil {
			return p
		}
		return "powershell.exe"
	}
	if p, err := exec.LookPath("pwsh"); err == nil {
		return p
	}
	return "sh"
}

// encodeUTF16LEBase64 encodes a PowerShell script for `-EncodedCommand`, avoiding all escaping/encoding issues.
func encodeUTF16LEBase64(script string) string {
	u16 := utf16.Encode([]rune(script))
	var buf bytes.Buffer
	buf.Grow(len(u16) * 2)
	for _, r := range u16 {
		buf.WriteByte(byte(r))
		buf.WriteByte(byte(r >> 8))
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// StartAndWait launches a PowerShell command and waits up to waitSeconds synchronously.
// If the command is still running after waitSeconds, it continues in the background without being killed.
func (m *PowerShellManager) StartAndWait(ctx context.Context, command, cwd string, waitSeconds int) (*PowerShellTaskSnapshot, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, fmt.Errorf("command is required")
	}
	if waitSeconds < 0 {
		waitSeconds = defaultPSWaitSeconds
	}
	if waitSeconds > maxPSWaitSeconds {
		waitSeconds = maxPSWaitSeconds
	}

	taskID, err := randomToken("ps_", 6)
	if err != nil {
		return nil, fmt.Errorf("generate task_id: %w", err)
	}

	var cmd *exec.Cmd
	shell := m.shellBin
	if runtime.GOOS == "windows" || strings.Contains(strings.ToLower(shell), "pwsh") {
		wrapped := "[Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" +
			"$OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" +
			command
		encoded := encodeUTF16LEBase64(wrapped)
		cmd = exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded)
	} else {
		cmd = exec.Command(shell, "-c", command)
	}

	if strings.TrimSpace(cwd) != "" {
		cmd.Dir = strings.TrimSpace(cwd)
	}
	hideChildWindow(cmd)

	stdoutBuf := newCappedTailBuffer(maxTaskBufferBytes)
	stderrBuf := newCappedTailBuffer(maxTaskBufferBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start command: %w", err)
	}

	task := &PowerShellTask{
		ID:        taskID,
		Command:   command,
		Cwd:       cmd.Dir,
		Shell:     shell,
		PID:       cmd.Process.Pid,
		StartedAt: time.Now().UTC(),
		cmd:       cmd,
		stdout:    stdoutBuf,
		stderr:    stderrBuf,
		done:      make(chan struct{}),
		status:    "running",
	}

	m.mu.Lock()
	m.tasks[taskID] = task
	m.pruneOldFinishedLocked()
	m.mu.Unlock()

	go func() {
		waitErr := cmd.Wait()
		now := time.Now().UTC()

		task.mu.Lock()
		task.finishedAt = now
		if task.status != "killed" {
			if waitErr == nil {
				code := 0
				task.exitCode = &code
				task.status = "completed"
			} else if exitErr, ok := waitErr.(*exec.ExitError); ok {
				code := exitErr.ExitCode()
				task.exitCode = &code
				task.status = "completed"
			} else {
				task.status = "failed"
				task.runErr = waitErr.Error()
			}
		} else if exitErr, ok := waitErr.(*exec.ExitError); ok {
			code := exitErr.ExitCode()
			task.exitCode = &code
		}
		task.mu.Unlock()
		close(task.done)
	}()

	// Synchronous fast-return window
	if waitSeconds > 0 {
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		defer timer.Stop()
		select {
		case <-task.done:
		case <-timer.C:
		case <-ctx.Done():
		}
	}

	return task.snapshot(defaultReturnOutputMax), nil
}

// GetAndWait fetches a task snapshot, optionally waiting up to waitSeconds if still running.
func (m *PowerShellManager) GetAndWait(ctx context.Context, taskID string, waitSeconds int) (*PowerShellTaskSnapshot, error) {
	task, ok := m.getTask(taskID)
	if !ok {
		return nil, fmt.Errorf("unknown task_id %q", taskID)
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}
	if waitSeconds > maxPSWaitSeconds {
		waitSeconds = maxPSWaitSeconds
	}
	if waitSeconds > 0 {
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		defer timer.Stop()
		select {
		case <-task.done:
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return task.snapshot(defaultReturnOutputMax), nil
}

// Kill terminates a running task and its entire child process tree.
func (m *PowerShellManager) Kill(taskID string) (*PowerShellTaskSnapshot, error) {
	task, ok := m.getTask(taskID)
	if !ok {
		return nil, fmt.Errorf("unknown task_id %q", taskID)
	}

	task.mu.Lock()
	alreadyDone := task.status != "running"
	if !alreadyDone {
		task.status = "killed"
	}
	pid := task.PID
	task.mu.Unlock()

	if !alreadyDone && pid > 0 {
		killProcessTree(pid, task.cmd)
		select {
		case <-task.done:
		case <-time.After(3 * time.Second):
		}
	}
	return task.snapshot(defaultReturnOutputMax), nil
}

// List returns summaries of all running and recently finished tasks (newest first).
func (m *PowerShellManager) List() []PowerShellTaskSnapshot {
	m.mu.RLock()
	items := make([]*PowerShellTask, 0, len(m.tasks))
	for _, t := range m.tasks {
		items = append(items, t)
	}
	m.mu.RUnlock()

	sort.Slice(items, func(i, j int) bool {
		return items[i].StartedAt.After(items[j].StartedAt)
	})

	out := make([]PowerShellTaskSnapshot, 0, len(items))
	for _, t := range items {
		snap := t.snapshot(512)
		if len(snap.Command) > 200 {
			snap.Command = snap.Command[:200] + "..."
		}
		out = append(out, *snap)
	}
	return out
}

// KillAll terminates all active background PowerShell tasks on agent shutdown.
func (m *PowerShellManager) KillAll() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.tasks))
	for id, t := range m.tasks {
		t.mu.RLock()
		running := t.status == "running"
		t.mu.RUnlock()
		if running {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()

	for _, id := range ids {
		_, _ = m.Kill(id)
	}
}

func (m *PowerShellManager) getTask(taskID string) (*PowerShellTask, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[strings.TrimSpace(taskID)]
	return t, ok
}

func (m *PowerShellManager) pruneOldFinishedLocked() {
	var finished []*PowerShellTask
	for _, t := range m.tasks {
		t.mu.RLock()
		isFinished := t.status != "running"
		t.mu.RUnlock()
		if isFinished {
			finished = append(finished, t)
		}
	}
	if len(finished) <= maxRetainedFinished {
		return
	}
	sort.Slice(finished, func(i, j int) bool {
		return finished[i].StartedAt.After(finished[j].StartedAt)
	})
	for _, old := range finished[maxRetainedFinished:] {
		delete(m.tasks, old.ID)
	}
}

func (t *PowerShellTask) snapshot(maxOutputBytes int) *PowerShellTaskSnapshot {
	t.mu.RLock()
	status := t.status
	var exitCode *int
	if t.exitCode != nil {
		v := *t.exitCode
		exitCode = &v
	}
	finishedAt := t.finishedAt
	runErr := t.runErr
	t.mu.RUnlock()

	stdout, outTrunc, outTotal := t.stdout.Snapshot(maxOutputBytes)
	stderr, errTrunc, errTotal := t.stderr.Snapshot(maxOutputBytes)

	endTime := finishedAt
	if endTime.IsZero() {
		endTime = time.Now().UTC()
	}
	elapsed := endTime.Sub(t.StartedAt).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}

	snap := &PowerShellTaskSnapshot{
		TaskID:          t.ID,
		Status:          status,
		PID:             t.PID,
		ExitCode:        exitCode,
		Command:         t.Command,
		Cwd:             t.Cwd,
		Shell:           t.Shell,
		StartedAt:       t.StartedAt.Format(time.RFC3339),
		ElapsedSeconds:  float64(int(elapsed*100)) / 100,
		Stdout:          stdout,
		Stderr:          stderr,
		StdoutTruncated: outTrunc,
		StderrTruncated: errTrunc,
		StdoutBytes:     outTotal,
		StderrBytes:     errTotal,
		Error:           runErr,
	}
	if !finishedAt.IsZero() {
		snap.FinishedAt = finishedAt.Format(time.RFC3339)
	}
	switch status {
	case "running":
		snap.Message = "Command is still running in the background. Use manage_powershell with action='wait'/'status' to check progress or action='kill' to stop it if stuck."
	case "killed":
		snap.Message = "Command process tree was terminated."
	}
	return snap
}

func killProcessTree(pid int, cmd *exec.Cmd) {
	if runtime.GOOS == "windows" {
		killCmd := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))
		hideChildWindow(killCmd)
		_ = killCmd.Run()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
