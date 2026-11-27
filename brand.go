package main

import (
	_ "embed"
	"net/http"
)

//go:embed assets/icon-128.png
var embeddedIconPNG []byte

//go:embed assets/favicon.ico
var embeddedFaviconICO []byte

func registerBrandRoutes(mux *http.ServeMux) {
	servePNG := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(embeddedIconPNG)
	}
	serveICO := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(embeddedFaviconICO)
	}

	mux.HandleFunc("GET /icon.png", servePNG)
	mux.HandleFunc("GET /apple-touch-icon.png", servePNG)
	mux.HandleFunc("GET /favicon.ico", serveICO)
}
