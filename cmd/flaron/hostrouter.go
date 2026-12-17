package main

import (
	"net/http"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

type hostRouter struct {
	adminHost    string
	adminHandler http.Handler
	proxyHandler http.Handler
}

func (h *hostRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.adminHost != "" && myhttp.NormalizeHost(r.Host) == myhttp.NormalizeHost(h.adminHost) {
		h.adminHandler.ServeHTTP(w, r)
		return
	}
	h.proxyHandler.ServeHTTP(w, r)
}
