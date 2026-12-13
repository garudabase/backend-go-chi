package middleware

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/garudabase/backend-go-chi/internal/core/crypto"
	httputil "github.com/garudabase/backend-go-chi/internal/core/http"
	"github.com/garudabase/backend-go-chi/internal/module/access"
	"github.com/garudabase/backend-go-chi/internal/module/audit"
	"github.com/garudabase/backend-go-chi/internal/module/session"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type ctxKey string

const (
	authCtxKey  ctxKey = "auth_ctx"
	traceCtxKey ctxKey = "trace_id"
)

type AuthContext struct {
	UserID      string
	Email       string
	SessionID   string
	Roles       []string
	Permissions []string
}

func GetAuth(ctx context.Context) (AuthContext, bool) {
	v, ok := ctx.Value(authCtxKey).(AuthContext)
	return v, ok
}

func GetTraceID(ctx context.Context) string {
	if v, ok := ctx.Value(traceCtxKey).(string); ok {
		return v
	}
	return ""
}

func CorrelationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if traceID == "" || len(traceID) > 64 {
			id, _ := uuid.NewV7()
			traceID = id.String()
		}
		w.Header().Set("X-Request-Id", traceID)
		ctx := context.WithValue(r.Context(), traceCtxKey, traceID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		w.Header().Set("X-Robots-Tag", "noindex")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		next.ServeHTTP(w, r)
	})
}

func ClientIP(r *http.Request, trustedProxies []string) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	trusted := false
	for _, p := range trustedProxies {
		if p == host {
			trusted = true
			break
		}
	}
	if trusted {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
	}
	return host
}

func RateLimit(redisClient *redis.Client, bucket string, limit int64, window time.Duration, trustedProxies []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if redisClient == nil {
				next.ServeHTTP(w, r)
				return
			}
			ip := ClientIP(r, trustedProxies)
			key := fmt.Sprintf("rl:%s:%s", bucket, ip)
			count, err := redisClient.Incr(r.Context(), key).Result()
			if err == nil {
				if count == 1 {
					_ = redisClient.Expire(r.Context(), key, window).Err()
				}
				if count > limit {
					w.Header().Set("Retry-After", fmt.Sprintf("%d", int(window.Seconds())))
					httputil.WriteProblem(w, r, http.StatusTooManyRequests, "rate_limit.exceeded")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func Authenticate(jwtMgr *crypto.JWTManager, sessSvc *session.Service, accessSvc *access.Service, logger *audit.Logger, trustedProxies []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if !strings.HasPrefix(authHeader, "Bearer ") {
				httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.token_required")
				return
			}
			tokenStr := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			if tokenStr == "" {
				httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.token_required")
				return
			}

			claims, err := jwtMgr.VerifyAccessToken(tokenStr)
			if err != nil {
				logger.Log(r.Context(), "WARN", "security", GetTraceID(r.Context()), "", "", ClientIP(r, trustedProxies), "auth.token.invalid", "token", "", "failure", nil)
				httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.invalid_token")
				return
			}

			if !sessSvc.IsActive(r.Context(), claims.SessionID) {
				httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.session_revoked")
				return
			}

			roles, perms, err := accessSvc.ResolveUserAccess(r.Context(), claims.Subject)
			if err != nil {
				httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
				return
			}

			authCtx := AuthContext{
				UserID:      claims.Subject,
				Email:       claims.Email,
				SessionID:   claims.SessionID,
				Roles:       roles,
				Permissions: perms,
			}
			ctx := context.WithValue(r.Context(), authCtxKey, authCtx)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func RequirePermission(permission string, logger *audit.Logger, trustedProxies []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authCtx, ok := GetAuth(r.Context())
			if !ok {
				httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.token_required")
				return
			}
			if !access.HasPermission(authCtx.Roles, authCtx.Permissions, permission) {
				logger.Log(r.Context(), "WARN", "security", GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, ClientIP(r, trustedProxies), "rbac.denied", "permission", permission, "failure", nil)
				httputil.WriteProblem(w, r, http.StatusForbidden, "rbac.forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
