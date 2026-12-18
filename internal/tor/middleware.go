package tor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

var (
	urlHostTokenRe    = regexp.MustCompile(`(?i)(https?:|wss?:|)//([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	htmlHeadOpenTagRe = regexp.MustCompile(`(?i)<head(?:\s[^>]*)?>`)
	cspNonceValRe     = regexp.MustCompile(`^[A-Za-z0-9+/=_-]+$`)
)

const (
	// HeaderFlaronTor is stamped authoritatively by Flaron on Tor traffic:
	// "exit" for clearnet traffic from a known Tor exit IP, or "onion" for
	// requests entering via Flaron's loopback .onion listener.
	HeaderFlaronTor     = "X-Flaron-Tor"
	HeaderOnionLocation = "Onion-Location"

	onionHTTPShimPath   = "/.flaron/onion-http-shim.js"
	maxRewriteBodyBytes = 4 << 20 // 4 MiB safety cap for optional body rewriting
)

type onionShimConfig struct {
	OnionBase         string            `json:"onionBase"`
	BaseDomain        string            `json:"baseDomain,omitempty"`
	IncludeSubdomains bool              `json:"includeSubdomains,omitempty"`
	HostMap           map[string]string `json:"hostMap,omitempty"`
}

func buildOnionHTTPShimJS(rw *onionRewriter) string {
	cfg := onionShimConfig{}
	if rw != nil {
		cfg.OnionBase = rw.onionBase
		cfg.BaseDomain = rw.baseDomain
		cfg.IncludeSubdomains = rw.includeSubdomains
		if len(rw.c2o) > 0 {
			cfg.HostMap = rw.c2o
		}
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		rawCfg = []byte("{}")
	}
	return "(function(cfg){\n" + onionHTTPShimJSBody + "})(" + string(rawCfg) + ");\n"
}

// onionHTTPShimJSBody is the body of the per-service same-origin compatibility
// shim served on .onion hosts. It downgrades https:// and wss:// on same-root
// .onion targets and rewrites mapped clearnet hosts (current domain, base
// domain, explicit domain_aliases, and *.baseDomain when includeSubdomains is
// enabled) to their http:// / ws:// .onion equivalents while leaving external
// hosts and relative URLs untouched.
const onionHTTPShimJSBody = `"use strict";
if(typeof window==="undefined"||window.__flaronOnionHTTPShim)return;
var loc=window.location;
if(!loc||loc.protocol!=="http:")return;
var host=(loc.hostname||"").toLowerCase();
if(!host.endsWith(".onion"))return;
var labels=host.split(".");
if(labels.length<2)return;
var onionBase=((cfg&&cfg.onionBase)||labels.slice(-2).join(".")).toLowerCase().replace(/\.$/,"");
var baseDomain=((cfg&&cfg.baseDomain)||"").toLowerCase().replace(/\.$/,"");
var includeSubdomains=Boolean(cfg&&cfg.includeSubdomains);
var hostMap=(cfg&&cfg.hostMap&&typeof cfg.hostMap==="object")?cfg.hostMap:{};
var subRe=/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/;
window.__flaronOnionHTTPShim=true;

function mapHost(h){
  h=(h||"").toLowerCase().replace(/\.$/,"");
  if(!h)return null;
  if(h===onionBase||h.endsWith("."+onionBase)){
    return {host:h,isClearnet:false};
  }
  if(Object.prototype.hasOwnProperty.call(hostMap,h)){
    var mapped=hostMap[h];
    if(typeof mapped==="string"&&mapped){
      return {host:mapped,isClearnet:true};
    }
  }
  if(includeSubdomains&&baseDomain&&h.endsWith("."+baseDomain)){
    var sub=h.slice(0,-(baseDomain.length+1));
    if(sub&&subRe.test(sub)){
      return {host:sub+"."+onionBase,isClearnet:true};
    }
  }
  return null;
}

function rewrite(raw,allowWS){
  var isURL=typeof URL!=="undefined"&&raw instanceof URL;
  var s=isURL?raw.href:raw;
  if(typeof s!=="string")return raw;
  var trimmed=s.trim();
  var isProtoRel=/^\/\/[^/]/.test(trimmed);
  var isHTTPS=/^https:/i.test(trimmed);
  var isHTTP=/^http:/i.test(trimmed);
  var isWSS=allowWS&&/^wss:/i.test(trimmed);
  var isWS=allowWS&&/^ws:/i.test(trimmed);
  if(!isProtoRel&&!isHTTPS&&!isHTTP&&!isWSS&&!isWS)return raw;
  try{
    var parseInput=isProtoRel?((allowWS?"ws:":"http:")+trimmed):trimmed;
    var u=new URL(parseInput);
    var mapped=mapHost(u.hostname);
    if(!mapped)return raw;
    if(!mapped.isClearnet){
      if(isProtoRel)return raw;
      if(u.protocol==="https:"){
        u.protocol="http:";
        if(u.port==="443")u.port="";
      }else if(allowWS&&u.protocol==="wss:"){
        u.protocol="ws:";
        if(u.port==="443")u.port="";
      }else{
        return raw;
      }
      return isURL?u:u.toString();
    }
    if(u.protocol==="https:"||u.protocol==="http:"){
      u.protocol="http:";
    }else if(allowWS&&(u.protocol==="wss:"||u.protocol==="ws:")){
      u.protocol="ws:";
    }else{
      return raw;
    }
    u.hostname=mapped.host;
    if(u.port==="443"||u.port==="80")u.port="";
    return isURL?u:u.toString();
  }catch(_){
    return raw;
  }
}

var OrigRequest=window.Request;
function cloneRequestWithURL(req,nextURL,init){
  var opts={
    method:req.method,
    headers:req.headers,
    mode:req.mode==="navigate"?"same-origin":req.mode,
    credentials:req.credentials,
    cache:req.cache,
    redirect:req.redirect,
    referrer:rewrite(req.referrer,false),
    referrerPolicy:req.referrerPolicy,
    integrity:req.integrity,
    keepalive:req.keepalive,
    signal:req.signal
  };
  if(req.method!=="GET"&&req.method!=="HEAD"&&req.body!=null&&(!init||init.body===undefined)){
    opts.body=req.body;
    opts.duplex="half";
  }
  var rebuilt=new OrigRequest(nextURL,opts);
  return init!==undefined?new OrigRequest(rebuilt,init):rebuilt;
}

if(typeof OrigRequest==="function"&&typeof Proxy==="function"){
  var WrappedRequest=new Proxy(OrigRequest,{
    construct:function(target,args,newTarget){
      if(args.length>0){
        var input=args[0];
        var init=args.length>1?args[1]:undefined;
        if(typeof input==="string"||(typeof URL!=="undefined"&&input instanceof URL)){
          var next=rewrite(input,false);
          if(next!==input){
            args=init!==undefined?[next,init]:[next];
          }
        }else if(input instanceof OrigRequest){
          var nextURL=rewrite(input.url,false);
          if(nextURL!==input.url){
            return cloneRequestWithURL(input,nextURL,init);
          }
        }
      }
      return Reflect.construct(target,args,newTarget===WrappedRequest?target:newTarget);
    }
  });
  window.Request=WrappedRequest;
}

var origFetch=window.fetch;
if(typeof origFetch==="function"){
  window.fetch=function(input,init){
    if(typeof input==="string"||(typeof URL!=="undefined"&&input instanceof URL)){
      input=rewrite(input,false);
    }else if(typeof OrigRequest==="function"&&input instanceof OrigRequest){
      var nextURL=rewrite(input.url,false);
      if(nextURL!==input.url){
        input=cloneRequestWithURL(input,nextURL,init);
        init=undefined;
      }
    }
    return init!==undefined?origFetch.call(window,input,init):origFetch.call(window,input);
  };
}

if(typeof XMLHttpRequest==="function"&&XMLHttpRequest.prototype&&typeof XMLHttpRequest.prototype.open==="function"){
  var origXHROpen=XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open=function(method,url){
    var args=Array.prototype.slice.call(arguments);
    if(args.length>=2){
      args[1]=rewrite(args[1],false);
    }
    return origXHROpen.apply(this,args);
  };
}

var OrigWebSocket=window.WebSocket;
if(typeof OrigWebSocket==="function"&&typeof Proxy==="function"){
  var WrappedWebSocket=new Proxy(OrigWebSocket,{
    construct:function(target,args,newTarget){
      if(args.length>0){
        var next=rewrite(args[0],true);
        if(next!==args[0]){
          args=Array.prototype.slice.call(args);
          args[0]=next;
        }
      }
      return Reflect.construct(target,args,newTarget===WrappedWebSocket?target:newTarget);
    }
  });
  window.WebSocket=WrappedWebSocket;
}

var OrigEventSource=window.EventSource;
if(typeof OrigEventSource==="function"&&typeof Proxy==="function"){
  var WrappedEventSource=new Proxy(OrigEventSource,{
    construct:function(target,args,newTarget){
      if(args.length>0){
        var next=rewrite(args[0],false);
        if(next!==args[0]){
          args=Array.prototype.slice.call(args);
          args[0]=next;
        }
      }
      return Reflect.construct(target,args,newTarget===WrappedEventSource?target:newTarget);
    }
  });
  window.EventSource=WrappedEventSource;
}

if(typeof navigator!=="undefined"&&typeof navigator.sendBeacon==="function"){
  var origSendBeacon=navigator.sendBeacon.bind(navigator);
  navigator.sendBeacon=function(url,data){
    var next=rewrite(url,false);
    return arguments.length>1?origSendBeacon(next,data):origSendBeacon(next);
  };
}
`

// ClearnetMiddleware runs on the clearnet HTTPS pipeline:
//  1. Strips spoofed client X-Flaron-Tor headers and stamps X-Flaron-Tor: exit
//     when the client IP matches the current Tor exit list.
//  2. Injects the Onion-Location header on HTTPS responses for domains mapped
//     to an enabled OnionServiceConfig with advertise_onion_location=true.
func (m *Manager) ClearnetMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(HeaderFlaronTor)

		clientIP := extractClientIPFromRequest(r)
		if clientIP != "" && m.exitList != nil && m.exitList.IsExitIPString(clientIP) {
			r.Header.Set(HeaderFlaronTor, "exit")
		}

		isHTTPS := r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
		if isHTTPS && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			host := normalizeHost(r.Host)
			if onionHost := m.lookupOnionForClearnetHost(host); onionHost != "" {
				w.Header().Set(HeaderOnionLocation, "http://"+onionHost+r.URL.RequestURI())
			}
		}

		next.ServeHTTP(w, r)
	})
}

// lookupOnionForClearnetHost maps a clearnet domain to its advertised .onion
// hostname across all enabled OnionServiceConfigs with advertise_onion_location.
func (m *Manager) lookupOnionForClearnetHost(host string) string {
	if m == nil || m.store == nil || host == "" {
		return ""
	}
	for _, svc := range m.store.ListOnionServices() {
		if svc == nil || !svc.Enabled || !svc.AdvertiseOnionLocation || svc.OnionAddress == "" {
			continue
		}
		onionBase := strings.ToLower(strings.TrimSpace(svc.OnionAddress))
		baseDom := normalizeHost(svc.BaseDomain)
		if baseDom != "" && host == baseDom {
			return onionBase
		}
		// Check explicit domain_aliases (sublabel -> clearnet domain).
		if len(svc.DomainAliases) > 0 {
			keys := make([]string, 0, len(svc.DomainAliases))
			for k := range svc.DomainAliases {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, sub := range keys {
				if normalizeHost(svc.DomainAliases[sub]) == host {
					subClean := strings.ToLower(strings.Trim(strings.TrimSpace(sub), "."))
					if subClean == "" || subClean == "@" {
						return onionBase
					}
					return subClean + "." + onionBase
				}
			}
		}
		// Check wildcard subdomains when include_subdomains is enabled.
		if svc.IncludeSubdomains && baseDom != "" && strings.HasSuffix(host, "."+baseDom) {
			sub := strings.TrimSuffix(host, "."+baseDom)
			if sub != "" {
				return sub + "." + onionBase
			}
		}
	}
	return ""
}

// OnionHandler handles inbound HTTP traffic on the loopback listener registered
// with Tor ControlPort (ADD_ONION Port=80,<listenAddr>). It maps [sub.]<56>.onion
// to the target clearnet DomainConfig, enforces Edge Sovereignty, stamps
// X-Flaron-Tor: onion, rewrites headers (Location, Set-Cookie, CSP, CORS) and
// optionally rewrites safe text response bodies (skipping ActivityPub JSON-LD).
func (m *Manager) OnionHandler(pipeline http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := normalizeHost(r.Host)
		if !strings.HasSuffix(reqHost, ".onion") {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}

		svc, targetDomain, ok := m.resolveOnionInboundHost(reqHost)
		if !ok || svc == nil || targetDomain == "" {
			http.NotFound(w, r)
			return
		}

		// Enforce Edge Sovereignty for both the OnionService and target clearnet domain.
		if m.nodeID != "" {
			if allowed, eff := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); !allowed {
				status := eff.BlockedHTTPStatus()
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Flaron-Sovereignty", "excluded-edge")
				http.Error(w, http.StatusText(status), status)
				return
			}
			if allowed, eff := m.store.IsNodeIDCompliantForDomain(targetDomain, m.nodeID); !allowed {
				status := eff.BlockedHTTPStatus()
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Flaron-Sovereignty", "excluded-edge")
				http.Error(w, http.StatusText(status), status)
				return
			}
		}

		rewriter := newOnionRewriter(svc, reqHost, targetDomain)

		// Serve per-service same-origin .onion HTTP-scheme compatibility shim
		// after host resolution and Edge Sovereignty checks.
		if r.URL.Path == onionHTTPShimPath && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			shimJS := buildOnionHTTPShimJS(rewriter)
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("Vary", "Host")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
			w.Header().Set("Content-Length", strconv.Itoa(len(shimJS)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, shimJS)
			}
			return
		}

		reqOrigin := strings.TrimSpace(r.Header.Get("Origin"))

		// Rewrite inbound request to target clearnet domain.
		req := r.Clone(r.Context())
		req.Host = targetDomain
		req.URL.Host = targetDomain
		req.Header.Set(HeaderFlaronTor, "onion")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", targetDomain)

		if orig := req.Header.Get("Origin"); orig != "" {
			req.Header.Set("Origin", rewriteURLHost(orig, rewriter.mapOnionHost, "https"))
		}
		if ref := req.Header.Get("Referer"); ref != "" {
			req.Header.Set("Referer", rewriteURLHost(ref, rewriter.mapOnionHost, "https"))
		}
		acceptsHTML := r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
		if svc.RewriteResponseBodies || acceptsHTML {
			// Request fresh uncompressed responses so body rewriting and HTML
			// .onion shim injection operate cleanly without br/zstd or stale 304.
			req.Header.Del("Accept-Encoding")
			req.Header.Del("If-None-Match")
		}

		rw := &onionResponseWriter{
			ResponseWriter: w,
			rewriter:       rewriter,
			rewriteBodies:  svc.RewriteResponseBodies,
			isHead:         r.Method == http.MethodHead,
			reqOrigin:      reqOrigin,
		}
		pipeline.ServeHTTP(rw, req)
		rw.finish()
	})
}

func (m *Manager) resolveOnionInboundHost(onionHost string) (*pb.OnionServiceConfig, string, bool) {
	// Extract the 56-char base32 + ".onion" root address (last 2 labels).
	labels := strings.Split(onionHost, ".")
	if len(labels) < 2 || labels[len(labels)-1] != "onion" {
		return nil, "", false
	}
	baseOnion := labels[len(labels)-2] + ".onion"
	subLabel := ""
	if len(labels) > 2 {
		subLabel = strings.Join(labels[:len(labels)-2], ".")
	}

	svc, ok := m.store.GetOnionServiceByAddress(baseOnion)
	if !ok || svc == nil || !svc.Enabled {
		return nil, "", false
	}

	baseDom := normalizeHost(svc.BaseDomain)
	if subLabel == "" {
		if baseDom == "" {
			return nil, "", false
		}
		return svc, baseDom, true
	}

	if len(svc.DomainAliases) > 0 {
		for k, target := range svc.DomainAliases {
			if strings.EqualFold(strings.Trim(strings.TrimSpace(k), "."), subLabel) {
				if norm := normalizeHost(target); norm != "" {
					return svc, norm, true
				}
			}
		}
	}

	if svc.IncludeSubdomains && baseDom != "" {
		return svc, subLabel + "." + baseDom, true
	}
	return nil, "", false
}

type onionRewriter struct {
	c2o               map[string]string
	o2c               map[string]string
	baseDomain        string
	onionBase         string
	includeSubdomains bool
}

func newOnionRewriter(svc *pb.OnionServiceConfig, reqOnionHost, targetDomain string) *onionRewriter {
	rw := &onionRewriter{
		c2o:               make(map[string]string),
		o2c:               make(map[string]string),
		baseDomain:        normalizeHost(svc.BaseDomain),
		onionBase:         normalizeHost(svc.OnionAddress),
		includeSubdomains: svc.IncludeSubdomains,
	}
	add := func(clearnet, onion string) {
		clearnet = normalizeHost(clearnet)
		onion = normalizeHost(onion)
		if clearnet == "" || onion == "" {
			return
		}
		rw.c2o[clearnet] = onion
		rw.o2c[onion] = clearnet
	}

	add(rw.baseDomain, rw.onionBase)
	add(targetDomain, reqOnionHost)
	// Explicit domain_aliases take precedence over generic subdomain mappings.
	if len(svc.DomainAliases) > 0 {
		keys := make([]string, 0, len(svc.DomainAliases))
		for k := range svc.DomainAliases {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, sub := range keys {
			dom := svc.DomainAliases[sub]
			subClean := strings.ToLower(strings.Trim(strings.TrimSpace(sub), "."))
			if subClean == "" || subClean == "@" {
				add(dom, rw.onionBase)
			} else {
				add(dom, subClean+"."+rw.onionBase)
			}
		}
	}
	return rw
}

func isValidSubdomainPrefix(sub string) bool {
	if sub == "" || strings.HasPrefix(sub, ".") || strings.HasSuffix(sub, ".") || strings.Contains(sub, "..") {
		return false
	}
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (rw *onionRewriter) mapClearnetHost(raw string) (string, bool) {
	h := normalizeHost(raw)
	if h == "" {
		return "", false
	}
	if mapped, ok := rw.c2o[h]; ok {
		return mapped, true
	}
	if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" && strings.HasSuffix(h, "."+rw.baseDomain) {
		sub := strings.TrimSuffix(h, "."+rw.baseDomain)
		if isValidSubdomainPrefix(sub) {
			return sub + "." + rw.onionBase, true
		}
	}
	return "", false
}

func (rw *onionRewriter) mapOnionHost(raw string) (string, bool) {
	h := normalizeHost(raw)
	if h == "" {
		return "", false
	}
	if mapped, ok := rw.o2c[h]; ok {
		return mapped, true
	}
	if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" && strings.HasSuffix(h, "."+rw.onionBase) {
		sub := strings.TrimSuffix(h, "."+rw.onionBase)
		if isValidSubdomainPrefix(sub) {
			return sub + "." + rw.baseDomain, true
		}
	}
	return "", false
}

func rewriteURLHost(raw string, mapHost func(string) (string, bool), targetScheme string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	if mapped, ok := mapHost(u.Host); ok {
		u.Host = mapped
		if targetScheme != "" {
			u.Scheme = targetScheme
		}
		return u.String()
	}
	return raw
}

func rewriteSetCookie(raw string, mapHost func(string) (string, bool)) string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if i == 0 {
			out = append(out, part)
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "domain=") {
			domVal := strings.TrimPrefix(trimmed[7:], ".")
			if mapped, ok := mapHost(domVal); ok {
				trimmed = "Domain=" + mapped
			}
		}
		out = append(out, " "+trimmed)
	}
	return strings.Join(out, ";")
}

func (rw *onionRewriter) rewriteStringHosts(s string) string {
	return urlHostTokenRe.ReplaceAllStringFunc(s, func(match string) string {
		idx := strings.Index(match, "//")
		if idx < 0 {
			return match
		}
		scheme := match[:idx]
		host := match[idx+2:]
		mapped, ok := rw.mapClearnetHost(host)
		if !ok {
			return match
		}
		switch strings.ToLower(scheme) {
		case "https:", "http:":
			return "http://" + mapped
		case "wss:", "ws:":
			return "ws://" + mapped
		default:
			return "//" + mapped
		}
	})
}

func (rw *onionRewriter) rewriteCSPToken(tok string) string {
	// First rewrite any scheme://host[/path] occurrences.
	if strings.Contains(tok, "://") {
		// Handle wildcard CSP sources like https://*.example.com.
		if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" {
			if idx := strings.Index(tok, "://"); idx > 0 {
				scheme := strings.ToLower(tok[:idx+1])
				rest := tok[idx+3:]
				hostPart, suffix := rest, ""
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					hostPart, suffix = rest[:slash], rest[slash:]
				}
				if strings.EqualFold(hostPart, "*."+rw.baseDomain) {
					outScheme := "http:"
					if scheme == "wss:" || scheme == "ws:" {
						outScheme = "ws:"
					}
					return outScheme + "//*." + rw.onionBase + suffix
				}
			}
		}
		return rw.rewriteStringHosts(tok)
	}

	// Bare wildcard source like *.example.com.
	if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" && strings.EqualFold(tok, "*."+rw.baseDomain) {
		return "*." + rw.onionBase
	}
	// Bare host source like photos.cdn.example.com or example.com.
	if !strings.HasPrefix(tok, "'") && strings.Contains(tok, ".") && !strings.Contains(tok, ":") {
		hostPart, suffix := tok, ""
		if slash := strings.IndexByte(tok, '/'); slash >= 0 {
			hostPart, suffix = tok[:slash], tok[slash:]
		}
		if mapped, ok := rw.mapClearnetHost(hostPart); ok {
			return mapped + suffix
		}
	}
	return tok
}

// rewriteCSPHeader strips upgrade-insecure-requests and block-all-mixed-content
// (which break http://*.onion sites in Tor Browser) and rewrites clearnet host
// sources (including *.baseDomain sibling subdomains) to their .onion equivalents.
// When keepClearnetSources is true (i.e. rewrite_response_bodies is disabled),
// both the rewritten .onion source and the original clearnet source are emitted
// (deduplicated) so unrewritten media/asset URLs in HTML/JSON remain permitted.
func (rw *onionRewriter) rewriteCSPHeader(csp string, keepClearnetSources bool) string {
	rawDirectives := strings.Split(csp, ";")
	out := make([]string, 0, len(rawDirectives))
	for _, rawDir := range rawDirectives {
		dir := strings.TrimSpace(rawDir)
		if dir == "" {
			continue
		}
		tokens := strings.Fields(dir)
		if len(tokens) == 0 {
			continue
		}
		name := strings.ToLower(tokens[0])
		if name == "upgrade-insecure-requests" || name == "block-all-mixed-content" {
			continue
		}
		seen := make(map[string]struct{}, len(tokens)*2)
		rebuilt := make([]string, 0, len(tokens)*2)
		rebuilt = append(rebuilt, tokens[0])
		addToken := func(t string) {
			if _, dup := seen[t]; dup {
				return
			}
			seen[t] = struct{}{}
			rebuilt = append(rebuilt, t)
		}
		for _, origTok := range tokens[1:] {
			rewritten := rw.rewriteCSPToken(origTok)
			addToken(rewritten)
			if keepClearnetSources && rewritten != origTok {
				addToken(origTok)
			}
		}
		out = append(out, strings.Join(rebuilt, " "))
	}
	return strings.Join(out, "; ")
}

func extractCSPScriptNonce(cspValues []string) string {
	for _, csp := range cspValues {
		for _, rawDir := range strings.Split(csp, ";") {
			tokens := strings.Fields(strings.TrimSpace(rawDir))
			if len(tokens) < 2 || !strings.EqualFold(tokens[0], "script-src") {
				continue
			}
			for _, tok := range tokens[1:] {
				if len(tok) <= len("'nonce-'") || !strings.HasSuffix(tok, "'") {
					continue
				}
				if !strings.HasPrefix(strings.ToLower(tok), "'nonce-") {
					continue
				}
				val := tok[len("'nonce-") : len(tok)-1]
				if cspNonceValRe.MatchString(val) {
					return val
				}
			}
		}
	}
	return ""
}

func isHTMLContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.TrimSpace(strings.Split(ct, ";")[0])
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	return mt == "text/html" || mt == "application/xhtml+xml"
}

func injectOnionHTTPShim(html, nonce string) string {
	if strings.Contains(html, onionHTTPShimPath) {
		return html
	}
	loc := htmlHeadOpenTagRe.FindStringIndex(html)
	if loc == nil {
		return html
	}
	tag := `<script src="` + onionHTTPShimPath + `"></script>`
	if nonce != "" && cspNonceValRe.MatchString(nonce) {
		tag = `<script src="` + onionHTTPShimPath + `" nonce="` + nonce + `"></script>`
	}
	return html[:loc[1]] + tag + html[loc[1]:]
}

func isRewritableContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.TrimSpace(strings.Split(ct, ";")[0])
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	// STRICTLY skip ActivityPub & JSON-LD so federated object IDs are never mutated!
	if mt == "application/activity+json" || mt == "application/ld+json" {
		return false
	}
	switch mt {
	case "text/html", "text/css", "text/javascript", "application/javascript",
		"application/x-javascript", "application/json", "application/xml",
		"text/xml", "application/rss+xml", "application/atom+xml":
		return true
	default:
		return false
	}
}

type onionResponseWriter struct {
	http.ResponseWriter
	rewriter      *onionRewriter
	rewriteBodies bool
	isHead        bool
	reqOrigin     string

	headerDone     bool
	buffering      bool
	rewriteBody    bool
	injectShim     bool
	isGzip         bool
	cspScriptNonce string
	statusCode     int
	buf            bytes.Buffer
}

func (w *onionResponseWriter) WriteHeader(code int) {
	if w.headerDone {
		return
	}
	w.headerDone = true
	w.statusCode = code
	w.cspScriptNonce = extractCSPScriptNonce(w.Header().Values("Content-Security-Policy"))
	w.rewriteHeaders()

	h := w.Header()
	ct := h.Get("Content-Type")
	ce := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	canDecompress := ce == "" || ce == "gzip"
	w.rewriteBody = w.rewriteBodies && !w.isHead && code != http.StatusNoContent && code != http.StatusNotModified && isRewritableContentType(ct)
	w.injectShim = !w.isHead && code >= 200 && code < 300 && isHTMLContentType(ct)
	if (w.rewriteBody || w.injectShim) && canDecompress {
		if cl, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err != nil || cl <= maxRewriteBodyBytes {
			w.buffering = true
			w.isGzip = ce == "gzip"
			h.Del("Content-Length")
			return
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *onionResponseWriter) Write(p []byte) (int, error) {
	if !w.headerDone {
		w.WriteHeader(http.StatusOK)
	}
	if !w.buffering {
		return w.ResponseWriter.Write(p)
	}
	if w.buf.Len()+len(p) > maxRewriteBodyBytes {
		// Exceeded cap: flush unrewritten bytes and switch to direct streaming.
		w.buffering = false
		w.rewriteBody = false
		w.injectShim = false
		w.isGzip = false
		w.ResponseWriter.WriteHeader(w.statusCode)
		if w.buf.Len() > 0 {
			_, _ = w.ResponseWriter.Write(w.buf.Bytes())
			w.buf.Reset()
		}
		return w.ResponseWriter.Write(p)
	}
	return w.buf.Write(p)
}

func (w *onionResponseWriter) finish() {
	if !w.buffering {
		return
	}
	w.buffering = false
	rawBytes := w.buf.Bytes()
	if len(rawBytes) == 0 {
		w.ResponseWriter.WriteHeader(w.statusCode)
		return
	}

	bodyStr := ""
	if w.isGzip {
		gz, err := gzip.NewReader(bytes.NewReader(rawBytes))
		if err != nil {
			// Invalid gzip payload: pass through untouched.
			w.Header().Set("Content-Length", strconv.Itoa(len(rawBytes)))
			w.ResponseWriter.WriteHeader(w.statusCode)
			_, _ = w.ResponseWriter.Write(rawBytes)
			w.buf.Reset()
			return
		}
		decompressed, readErr := io.ReadAll(io.LimitReader(gz, maxRewriteBodyBytes+1))
		_ = gz.Close()
		if readErr != nil || len(decompressed) > maxRewriteBodyBytes {
			// Exceeded decompressed cap or read error: pass through original gzip bytes safely.
			w.Header().Set("Content-Length", strconv.Itoa(len(rawBytes)))
			w.ResponseWriter.WriteHeader(w.statusCode)
			_, _ = w.ResponseWriter.Write(rawBytes)
			w.buf.Reset()
			return
		}
		w.Header().Del("Content-Encoding")
		bodyStr = string(decompressed)
	} else {
		bodyStr = string(rawBytes)
	}
	w.buf.Reset()

	out := bodyStr
	if w.rewriteBody {
		out = w.rewriter.rewriteStringHosts(out)
	}
	if w.injectShim {
		out = injectOnionHTTPShim(out, w.cspScriptNonce)
	}
	if w.isGzip || out != bodyStr {
		w.Header().Del("ETag")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.ResponseWriter.WriteHeader(w.statusCode)
	_, _ = w.ResponseWriter.Write([]byte(out))
}

func (w *onionResponseWriter) Flush() {
	if !w.buffering {
		if f, ok := w.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (w *onionResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *onionResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.buffering {
		return nil, nil, errors.New("tor: cannot hijack buffered response")
	}
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *onionResponseWriter) rewriteHeaders() {
	h := w.Header()
	// HSTS, Alt-Svc (e.g. h3=":443"), and Onion-Location do not apply to .onion responses.
	h.Del("Strict-Transport-Security")
	h.Del("Alt-Svc")
	h.Del(HeaderOnionLocation)

	if loc := h.Get("Location"); loc != "" {
		h.Set("Location", rewriteURLHost(loc, w.rewriter.mapClearnetHost, "http"))
	}
	if acao := strings.TrimSpace(h.Get("Access-Control-Allow-Origin")); acao != "" && acao != "*" {
		if strings.EqualFold(w.reqOrigin, "null") &&
			strings.EqualFold(acao, "null") &&
			!strings.EqualFold(strings.TrimSpace(h.Get("Access-Control-Allow-Credentials")), "true") {
			h.Set("Access-Control-Allow-Origin", "*")
		} else {
			h.Set("Access-Control-Allow-Origin", rewriteURLHost(acao, w.rewriter.mapClearnetHost, "http"))
		}
	}
	keepClearnetSources := !w.rewriteBodies
	for _, cspKey := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		if vals := h.Values(cspKey); len(vals) > 0 {
			h.Del(cspKey)
			for _, v := range vals {
				if cleaned := w.rewriter.rewriteCSPHeader(v, keepClearnetSources); cleaned != "" {
					h.Add(cspKey, cleaned)
				}
			}
		}
	}
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		h.Del("Set-Cookie")
		for _, c := range cookies {
			h.Add("Set-Cookie", rewriteSetCookie(c, w.rewriter.mapClearnetHost))
		}
	}
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func extractClientIPFromRequest(r *http.Request) string {
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-Ip")); realIP != "" {
		if h, _, err := net.SplitHostPort(realIP); err == nil {
			return h
		}
		return realIP
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return strings.TrimSpace(r.RemoteAddr)
}
