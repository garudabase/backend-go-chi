package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/garudabase/backend-go-chi/internal/config"
	"github.com/garudabase/backend-go-chi/internal/core/crypto"
	"github.com/garudabase/backend-go-chi/internal/health"
	"github.com/garudabase/backend-go-chi/internal/module/access"
	"github.com/garudabase/backend-go-chi/internal/module/audit"
	"github.com/garudabase/backend-go-chi/internal/module/auth"
	"github.com/garudabase/backend-go-chi/internal/module/session"
	"github.com/garudabase/backend-go-chi/internal/server"
)

func TestRouterSecurityHeadersAndProblemDetailsI18n(t *testing.T) {
	dir := t.TempDir()
	jwtMgr, err := crypto.NewJWTManager(filepath.Join(dir, "priv.pem"), filepath.Join(dir, "pub.pem"), "garudabase", "garudabase-api", 900, true)
	if err != nil {
		t.Fatalf("NewJWTManager failed: %v", err)
	}
	secretBox, _ := crypto.NewSecretBox("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	cfg := config.Config{
		AppEnv:           "dev",
		CORSAllowOrigins: []string{"http://localhost:4321"},
		TrustedProxies:   []string{"127.0.0.1"},
	}
	auditLogger := audit.NewLogger(nil, "test", "dev")
	accessSvc := access.NewService(nil, nil)
	sessionSvc := session.NewService(nil, nil, 3600)
	authHandler := auth.NewHandler(cfg, nil, nil, jwtMgr, secretBox, sessionSvc, accessSvc, auditLogger, nil)
	healthHandler := health.NewHandler(nil, nil)

	router := server.NewRouter(server.Dependencies{
		Config:  cfg,
		JWT:     jwtMgr,
		Health:  healthHandler,
		Auth:    authHandler,
		Access:  accessSvc,
		Session: sessionSvc,
		Audit:   auditLogger,
	})

	// 1. /health/live + Security Headers + X-Request-Id
	req := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health/live, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("expected X-Request-Id header")
	}

	// 2. Unauthenticated /api/v1/auth/me -> 401 Problem Details (en & id)
	for lang, wantDetail := range map[string]string{
		"en": "Authentication token is required.",
		"id": "Token autentikasi diperlukan.",
	} {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		req.Header.Set("Accept-Language", lang)
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		if rec.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatalf("expected application/problem+json, got %s", rec.Header().Get("Content-Type"))
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if body["error_code"] != "auth.token_required" || body["detail"] != wantDetail {
			t.Fatalf("unexpected problem body for %s: %+v", lang, body)
		}
	}
}
