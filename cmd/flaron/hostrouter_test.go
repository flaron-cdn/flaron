package main

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
)

func TestHostRouter_AdminHost_RoutesToAdmin(t *testing.T) {
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "admin")
		w.WriteHeader(http.StatusOK)
	})
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "proxy")
		w.WriteHeader(http.StatusOK)
	})

	router := &hostRouter{
		adminHost:    "admin.example.com",
		adminHandler: adminHandler,
		proxyHandler: proxyHandler,
	}

	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.Host = "admin.example.com"
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Header().Get("X-Handler") != "admin" {
		t.Errorf("expected admin handler, got %q", rec.Header().Get("X-Handler"))
	}
}

func TestHostRouter_ProxyHost_RoutesToProxy(t *testing.T) {
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "admin")
		w.WriteHeader(http.StatusOK)
	})
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "proxy")
		w.WriteHeader(http.StatusOK)
	})

	router := &hostRouter{
		adminHost:    "admin.example.com",
		adminHandler: adminHandler,
		proxyHandler: proxyHandler,
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "app.example.com"
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Header().Get("X-Handler") != "proxy" {
		t.Errorf("expected proxy handler, got %q", rec.Header().Get("X-Handler"))
	}
}

func TestHostRouter_AdminHostWithPort_RoutesToAdmin(t *testing.T) {
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "admin")
		w.WriteHeader(http.StatusOK)
	})
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "proxy")
		w.WriteHeader(http.StatusOK)
	})

	router := &hostRouter{
		adminHost:    "admin.example.com",
		adminHandler: adminHandler,
		proxyHandler: proxyHandler,
	}

	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.Host = "admin.example.com:443"
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Header().Get("X-Handler") != "admin" {
		t.Errorf("expected admin handler for host with port, got %q", rec.Header().Get("X-Handler"))
	}
}

func TestHostRouter_EmptyAdminHost_AllProxy(t *testing.T) {
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "admin")
		w.WriteHeader(http.StatusOK)
	})
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "proxy")
		w.WriteHeader(http.StatusOK)
	})

	router := &hostRouter{
		adminHost:    "",
		adminHandler: adminHandler,
		proxyHandler: proxyHandler,
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "anything.example.com"
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Header().Get("X-Handler") != "proxy" {
		t.Errorf("expected proxy handler when admin host is empty, got %q", rec.Header().Get("X-Handler"))
	}
}

func TestHostRouter_AdminAuth_WorksOn443(t *testing.T) {
	store := config.NewStore()
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	store.SetUser(&pb.User{
		Username:       "ops",
		PasswordHash:   hash,
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	})

	authSvc := admin.NewService(store, store, admin.ServiceConfig{
		LockoutThreshold: 5,
		LockoutDuration:  15 * time.Minute,
	})

	signingKey := sha256.Sum256([]byte("test-signing-key"))
	sm := admin.NewSessionManager(signingKey[:], 4*time.Hour)
	mw := admin.NewMiddleware(authSvc, sm, admin.MiddlewareConfig{
		RateLimit:       100,
		RateLimitWindow: time.Minute,
	})

	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := admin.GetAuthInfoFromRequest(r)
		if !ok {
			http.Error(w, "no auth", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Auth-User", info.Username)
		w.WriteHeader(http.StatusOK)
	})

	adminMux := http.NewServeMux()
	adminMux.Handle("/api/", mw.SecurityHeaders(
		mw.RequireCSRF(mw.RequireAuth(apiHandler))))
	adminMux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "admin-ui")
		w.WriteHeader(http.StatusOK)
	}))

	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "proxy")
		w.WriteHeader(http.StatusOK)
	})

	router := &hostRouter{
		adminHost:    "admin.test.com",
		adminHandler: adminMux,
		proxyHandler: proxyHandler,
	}

	t.Run("unauthenticated API returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil)
		req.Host = "admin.test.com"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("authenticated API returns user", func(t *testing.T) {
		cookie, err := sm.Create(admin.AuthInfo{
			Username:       "ops",
			Role:           pb.UserRole_ADMIN,
			AllowedDomains: []string{"*"},
		})
		if err != nil {
			t.Fatalf("create session: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil)
		req.Host = "admin.test.com"
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Auth-User") != "ops" {
			t.Errorf("X-Auth-User = %q, want ops", rec.Header().Get("X-Auth-User"))
		}
	})

	t.Run("admin UI served on root", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "admin.test.com"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Header().Get("X-Handler") != "admin-ui" {
			t.Errorf("expected admin-ui handler, got %q", rec.Header().Get("X-Handler"))
		}
	})

	t.Run("proxy host bypasses admin", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "app.example.com"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Header().Get("X-Handler") != "proxy" {
			t.Errorf("expected proxy handler, got %q", rec.Header().Get("X-Handler"))
		}
	})
}
