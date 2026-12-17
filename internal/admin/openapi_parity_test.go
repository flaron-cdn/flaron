package admin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type openAPISpec struct {
	OpenAPI    string                    `yaml:"openapi"`
	Info       map[string]any            `yaml:"info"`
	Servers    []openAPIServer           `yaml:"servers"`
	Tags       []openAPITag              `yaml:"tags"`
	Paths      map[string]map[string]any `yaml:"paths"`
	Components openAPIComponents         `yaml:"components"`
}

type openAPIServer struct {
	URL         string `yaml:"url"`
	Description string `yaml:"description"`
}

type openAPITag struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

type openAPIComponents struct {
	Schemas         map[string]any `yaml:"schemas"`
	Parameters      map[string]any `yaml:"parameters"`
	SecuritySchemes map[string]any `yaml:"securitySchemes"`
}

var (
	goWildcardParamRe = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\.\.\.\}`)
	openAPIParamRe    = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)
	ipv4LiteralRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	httpMethods       = map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "head": true, "options": true,
	}
)

func extractHandlerAPIRoutes(t *testing.T, handlerPath string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, handlerPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", handlerPath, err)
	}

	routes := make(map[string]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		pattern, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		parts := strings.Fields(pattern)
		if len(parts) != 2 || !strings.HasPrefix(parts[1], "/api/v1/") {
			return true
		}
		method := strings.ToUpper(parts[0])
		normPath := goWildcardParamRe.ReplaceAllString(parts[1], "{$1}")
		routes[method+" "+normPath] = true
		return true
	})

	if len(routes) < 100 {
		t.Fatalf("expected >= 100 /api/v1/ routes in %s, extracted only %d", handlerPath, len(routes))
	}
	return routes
}

func loadOpenAPISpec(t *testing.T) (*openAPISpec, []byte) {
	t.Helper()
	specPath := filepath.Join("..", "..", "docs", "openapi.yaml")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	var spec openAPISpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse %s as YAML: %v", specPath, err)
	}
	return &spec, raw
}

func TestOpenAPIParity(t *testing.T) {
	handlerRoutes := extractHandlerAPIRoutes(t, "handler.go")
	spec, _ := loadOpenAPISpec(t)

	if spec.OpenAPI != "3.1.0" {
		t.Fatalf("expected openapi version 3.1.0, got %q", spec.OpenAPI)
	}

	specRoutes := make(map[string]bool)
	for path, pathItem := range spec.Paths {
		if !strings.HasPrefix(path, "/api/v1/") {
			continue
		}
		for k := range pathItem {
			lower := strings.ToLower(k)
			if !httpMethods[lower] {
				continue
			}
			specRoutes[strings.ToUpper(lower)+" "+path] = true
		}
	}

	var undocumented []string
	for route := range handlerRoutes {
		if !specRoutes[route] {
			undocumented = append(undocumented, route)
		}
	}
	sort.Strings(undocumented)

	var stale []string
	for route := range specRoutes {
		if !handlerRoutes[route] {
			stale = append(stale, route)
		}
	}
	sort.Strings(stale)

	if len(undocumented) > 0 {
		t.Errorf("undocumented /api/v1/ routes in handler.go missing from docs/openapi.yaml (%d):\n  %s",
			len(undocumented), strings.Join(undocumented, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("stale /api/v1/ routes in docs/openapi.yaml not registered in handler.go (%d):\n  %s",
			len(stale), strings.Join(stale, "\n  "))
	}
}

func TestOpenAPISpecQuality(t *testing.T) {
	spec, raw := loadOpenAPISpec(t)

	declaredTags := make(map[string]bool, len(spec.Tags))
	for _, tag := range spec.Tags {
		if strings.TrimSpace(tag.Name) == "" {
			t.Errorf("empty tag name in top-level tags")
		}
		declaredTags[tag.Name] = true
	}

	seenOpIDs := make(map[string]string)
	for path, pathItem := range spec.Paths {
		expectedPathParams := make(map[string]bool)
		for _, m := range openAPIParamRe.FindAllStringSubmatch(path, -1) {
			expectedPathParams[m[1]] = true
		}

		for methodKey, rawOp := range pathItem {
			lower := strings.ToLower(methodKey)
			if !httpMethods[lower] {
				continue
			}
			opLabel := strings.ToUpper(lower) + " " + path
			op, ok := rawOp.(map[string]any)
			if !ok {
				t.Errorf("%s: operation must be a mapping", opLabel)
				continue
			}

			summary, _ := op["summary"].(string)
			if strings.TrimSpace(summary) == "" {
				t.Errorf("%s: missing non-empty summary", opLabel)
			}

			opID, _ := op["operationId"].(string)
			if strings.TrimSpace(opID) == "" {
				t.Errorf("%s: missing non-empty operationId", opLabel)
			} else if prev, dup := seenOpIDs[opID]; dup {
				t.Errorf("%s: duplicate operationId %q (already used by %s)", opLabel, opID, prev)
			} else {
				seenOpIDs[opID] = opLabel
			}

			tags, _ := op["tags"].([]any)
			if len(tags) == 0 {
				t.Errorf("%s: missing non-empty tags", opLabel)
			}
			for _, rawTag := range tags {
				tagName, _ := rawTag.(string)
				if !declaredTags[tagName] {
					t.Errorf("%s: tag %q not declared in top-level tags", opLabel, tagName)
				}
			}

			responses, _ := op["responses"].(map[string]any)
			if len(responses) == 0 {
				t.Errorf("%s: missing responses", opLabel)
			}

			declaredPathParams := make(map[string]bool)
			if params, ok := op["parameters"].([]any); ok {
				for _, rawParam := range params {
					pm, ok := rawParam.(map[string]any)
					if !ok {
						continue
					}
					if inVal, _ := pm["in"].(string); inVal == "path" {
						if nameVal, _ := pm["name"].(string); nameVal != "" {
							declaredPathParams[nameVal] = true
						}
					}
				}
			}
			for p := range expectedPathParams {
				if !declaredPathParams[p] {
					t.Errorf("%s: path parameter {%s} not declared in operation parameters", opLabel, p)
				}
			}
		}
	}

	// Verify every $ref across the entire document resolves.
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal generic YAML: %v", err)
	}
	var walkRefs func(v any)
	walkRefs = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if refVal, ok := x["$ref"].(string); ok {
				switch {
				case strings.HasPrefix(refVal, "#/components/schemas/"):
					name := strings.TrimPrefix(refVal, "#/components/schemas/")
					if _, exists := spec.Components.Schemas[name]; !exists {
						t.Errorf("unresolved schema $ref: %s", refVal)
					}
				case strings.HasPrefix(refVal, "#/components/parameters/"):
					name := strings.TrimPrefix(refVal, "#/components/parameters/")
					if _, exists := spec.Components.Parameters[name]; !exists {
						t.Errorf("unresolved parameter $ref: %s", refVal)
					}
				case strings.HasPrefix(refVal, "#/components/securitySchemes/"):
					name := strings.TrimPrefix(refVal, "#/components/securitySchemes/")
					if _, exists := spec.Components.SecuritySchemes[name]; !exists {
						t.Errorf("unresolved securityScheme $ref: %s", refVal)
					}
				default:
					t.Errorf("unexpected $ref target format: %s", refVal)
				}
			}
			for _, child := range x {
				walkRefs(child)
			}
		case []any:
			for _, item := range x {
				walkRefs(item)
			}
		}
	}
	walkRefs(doc)

	// Verify server URLs and IPv4 literals only use RFC-reserved example hosts/ranges.
	for _, srv := range spec.Servers {
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Errorf("invalid server URL %q: %v", srv.URL, err)
			continue
		}
		host := u.Hostname()
		if ip := net.ParseIP(host); ip != nil {
			if !isDocSafeIP(ip) {
				t.Errorf("server URL %q uses non-documentation IP %s", srv.URL, host)
			}
		} else if host != "localhost" && !strings.HasSuffix(host, ".example.com") && host != "example.com" {
			t.Errorf("server URL %q uses non-RFC example hostname %q", srv.URL, host)
		}
	}

	for _, match := range ipv4LiteralRe.FindAllString(string(raw), -1) {
		ip := net.ParseIP(match)
		if ip == nil {
			continue
		}
		if !isDocSafeIP(ip) {
			t.Errorf("docs/openapi.yaml contains non-documentation IPv4 literal: %s", match)
		}
	}
}

func isDocSafeIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	// Version strings like 3.1.0 are 3 octets so won't match ipv4LiteralRe,
	// allow RFC 5737 TEST-NET-1/2/3, RFC 1918, loopback, and unspecified 0.0.0.0.
	docCIDRs := []string{
		"192.0.2.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"0.0.0.0/8",
	}
	for _, cidr := range docCIDRs {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(v4) {
			return true
		}
	}
	return false
}
