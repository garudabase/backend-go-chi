package health

import (
	"context"
	"net/http"
	"time"

	httputil "github.com/garudabase/backend-go-chi/internal/core/http"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type Handler struct {
	db    *pgxpool.Pool
	redis *redis.Client
}

func NewHandler(db *pgxpool.Pool, redisClient *redis.Client) *Handler {
	return &Handler{db: db, redis: redisClient}
}

func (h *Handler) Live(w http.ResponseWriter, _ *http.Request) {
	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) Ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := h.db.Ping(ctx); err != nil {
		httputil.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "database": "down"})
		return
	}
	if h.redis != nil {
		if err := h.redis.Ping(ctx).Err(); err != nil {
			httputil.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "redis": "down"})
			return
		}
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) OpenAPISpec(w http.ResponseWriter, _ *http.Request) {
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"openapi": "3.0.3",
		"info": map[string]string{
			"title":   "GarudaBase API (Go + Chi)",
			"version": "1.0.0",
		},
		"paths": map[string]any{
			"/health/live":                   map[string]any{"get": map[string]any{"summary": "Liveness probe"}},
			"/health/ready":                  map[string]any{"get": map[string]any{"summary": "Readiness probe"}},
			"/api/v1/auth/register":          map[string]any{"post": map[string]any{"summary": "Register user"}},
			"/api/v1/auth/login":             map[string]any{"post": map[string]any{"summary": "Login with optional TOTP MFA"}},
			"/api/v1/auth/refresh":           map[string]any{"post": map[string]any{"summary": "Rotate refresh token"}},
			"/api/v1/auth/logout":            map[string]any{"post": map[string]any{"summary": "Revoke current session"}},
			"/api/v1/auth/me":                map[string]any{"get": map[string]any{"summary": "Get profile"}, "patch": map[string]any{"summary": "Update profile"}, "delete": map[string]any{"summary": "Anonymize account"}},
			"/api/v1/auth/me/avatar":         map[string]any{"post": map[string]any{"summary": "Upload avatar"}, "get": map[string]any{"summary": "Download avatar"}},
			"/api/v1/auth/change-password":   map[string]any{"post": map[string]any{"summary": "Change password"}},
			"/api/v1/auth/mfa/setup":         map[string]any{"post": map[string]any{"summary": "Generate TOTP MFA secret"}},
			"/api/v1/auth/mfa/verify":        map[string]any{"post": map[string]any{"summary": "Verify 6-digit TOTP code"}},
			"/api/v1/sessions":               map[string]any{"get": map[string]any{"summary": "List active sessions"}, "delete": map[string]any{"summary": "Revoke all sessions"}},
			"/api/v1/roles":                  map[string]any{"get": map[string]any{"summary": "List roles"}, "post": map[string]any{"summary": "Create role"}},
			"/api/v1/admin/users":            map[string]any{"get": map[string]any{"summary": "List users"}},
			"/api/v1/audit-logs":             map[string]any{"get": map[string]any{"summary": "List audit logs"}},
		},
	})
}
