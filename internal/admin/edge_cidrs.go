package admin

import (
	"net/http"
	"strings"

	"github.com/flaron-cdn/flaron/internal/proxy"
)

func (h *Handler) handleGetEdgeCIDRs(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	if domain != "" {
		info, ok := GetAuthInfoFromRequest(r)
		if ok && !info.CanManage() && !info.CanAccessDomain(domain) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		if _, ok := h.store.LookupDomainWithWildcard(domain); !ok {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
	}
	feed := proxy.BuildEdgeIPFeed(h.store, domain)
	proxy.WriteEdgeIPFeed(w, r, feed, proxy.WantsTextEdgeIPFormat(r))
}
