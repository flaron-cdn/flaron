package main

import (
	"net/http"
	"sync"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

type hostRouter struct {
	mu           sync.RWMutex
	adminHost    string
	adminHandler http.Handler
	proxyHandler http.Handler
}

func (h *hostRouter) SetAdminHost(host string) {
	h.mu.Lock()
	h.adminHost = myhttp.NormalizeHost(host)
	h.mu.Unlock()
}

func (h *hostRouter) AdminHost() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return myhttp.NormalizeHost(h.adminHost)
}

func (h *hostRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if ah := h.AdminHost(); ah != "" && myhttp.NormalizeHost(r.Host) == ah {
		h.adminHandler.ServeHTTP(w, r)
		return
	}
	h.proxyHandler.ServeHTTP(w, r)
}
