package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pquerna/otp/totp"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "gen-totp":
			runGenTOTP(os.Args[2:])
			return
		case "gen-secret":
			runGenSecret()
			return
		case "serve":
			runServer()
			return
		case "agent":
			runAgent()
			return
		case "-h", "--help", "help":
			printUsage()
			return
		}
	}
	runServer()
}

func printUsage() {
	fmt.Println(`My Windows Link - Single-user OAuth 2.1 + Tailscale On-Demand MCP Gateway & Windows Agent

Usage:
  my-windows-link [serve]       Start the VPS MCP gateway HTTP(S) server
  my-windows-link agent         Start the local Windows Agent (CUA Driver + Async PowerShell)
  my-windows-link gen-totp      Generate a new TOTP secret & otpauth URI for your authenticator
  my-windows-link gen-secret    Generate a random secret for shared Bearer auth`)
}

func runGenTOTP(args []string) {
	fs := flag.NewFlagSet("gen-totp", flag.ExitOnError)
	issuer := fs.String("issuer", "MyWindowsLink", "TOTP issuer name shown in authenticator app")
	account := fs.String("account", "owner", "Account label shown in authenticator app")
	_ = fs.Parse(args)

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      *issuer,
		AccountName: *account,
	})
	if err != nil {
		log.Fatalf("generate TOTP key: %v", err)
	}

	fmt.Printf("AUTH_TOTP_SECRET=%s\n", key.Secret())
	fmt.Printf("otpauth URI (import into 1Password / Authenticator):\n%s\n", key.URL())
}

func runGenSecret() {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("generate secret: %v", err)
	}
	fmt.Println(base64.RawURLEncoding.EncodeToString(b))
}

func buildHTTPHandler(cfg *Config, store *StateStore, prober *Prober) http.Handler {
	oauth := NewOAuthServer(cfg, store)
	mcp := NewMCPGateway(cfg, store, prober)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	registerBrandRoutes(mux)
	oauth.RegisterRoutes(mux)

	protectedMCP := oauth.RequireBearerAuth(mcp)
	mux.Handle("/mcp", protectedMCP)
	mux.Handle("/mcp/", protectedMCP)

	return loggingMiddleware(mux)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rw.status, time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func runServer() {
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	store, err := NewStateStore(cfg.StateFile)
	if err != nil {
		log.Fatalf("state store error: %v", err)
	}

	prober := NewProber(cfg)
	handler := buildHTTPHandler(cfg, store, prober)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      cfg.ToolCallTimeout + 15*time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			log.Printf("[server] My Windows Link gateway listening (HTTPS) on %s (public=%s, target=%s/%s:%d)",
				cfg.ListenAddr, cfg.PublicBaseURL, cfg.TargetTSHost, cfg.TargetTSIP, cfg.TargetMCPPort)
			if err := srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
			return
		}
		log.Printf("[server] My Windows Link gateway listening (HTTP) on %s (public=%s, target=%s/%s:%d)",
			cfg.ListenAddr, cfg.PublicBaseURL, cfg.TargetTSHost, cfg.TargetTSIP, cfg.TargetMCPPort)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("[server] fatal listen error: %v", err)
	case sig := <-sigCh:
		log.Printf("[server] received %v, shutting down gracefully...", sig)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[server] graceful shutdown error: %v", err)
	}
	log.Printf("[server] exited cleanly")
}
