package edgeops

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CookieConfig holds parameters for building a Set-Cookie header.
type CookieConfig struct {
	Name     string
	Value    string
	Path     string
	Domain   string
	MaxAge   int
	Secure   bool
	HTTPOnly bool
	SameSite string
}

// BuildSetCookie creates a Set-Cookie header value from the given config.
func BuildSetCookie(cfg CookieConfig) (string, error) {
	if cfg.Name == "" {
		return "", fmt.Errorf("edgeops: cookie name is required")
	}

	cookie := &http.Cookie{
		Name:     cfg.Name,
		Value:    cfg.Value,
		Path:     cfg.Path,
		Domain:   cfg.Domain,
		MaxAge:   cfg.MaxAge,
		Secure:   cfg.Secure,
		HttpOnly: cfg.HTTPOnly,
	}

	switch strings.ToLower(cfg.SameSite) {
	case "strict":
		cookie.SameSite = http.SameSiteStrictMode
	case "lax":
		cookie.SameSite = http.SameSiteLaxMode
	case "none":
		cookie.SameSite = http.SameSiteNoneMode
	}

	return cookie.String(), nil
}

// Timestamp returns the current time formatted per the given format string.
// Supported: "unix", "unix_ms"/"ms", "unix_ns"/"ns", "rfc3339", "rfc3339_nano", "http", "iso8601" (default).
func Timestamp(format string) string {
	now := time.Now()
	switch format {
	case "unix":
		return strconv.FormatInt(now.Unix(), 10)
	case "unix_ms", "ms":
		return strconv.FormatInt(now.UnixMilli(), 10)
	case "unix_ns", "ns":
		return strconv.FormatInt(now.UnixNano(), 10)
	case "rfc3339":
		return now.UTC().Format(time.RFC3339)
	case "rfc3339_nano":
		return now.UTC().Format(time.RFC3339Nano)
	case "http":
		return now.UTC().Format(http.TimeFormat)
	case "iso8601", "":
		return now.UTC().Format("2006-01-02T15:04:05Z")
	default:
		return now.UTC().Format(time.RFC3339)
	}
}
