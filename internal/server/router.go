package server

import (
	"net/http"
	"time"

	"github.com/garudabase/backend-go-chi/internal/config"
	"github.com/garudabase/backend-go-chi/internal/core/crypto"
	"github.com/garudabase/backend-go-chi/internal/health"
	"github.com/garudabase/backend-go-chi/internal/module/access"
	"github.com/garudabase/backend-go-chi/internal/module/audit"
	"github.com/garudabase/backend-go-chi/internal/module/auth"
	"github.com/garudabase/backend-go-chi/internal/module/middleware"
	"github.com/garudabase/backend-go-chi/internal/module/session"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/redis/go-redis/v9"
)

type Dependencies struct {
	Config    config.Config
	Redis     *redis.Client
	JWT       *crypto.JWTManager
	Health    *health.Handler
	Auth      *auth.Handler
	Access    *access.Service
	Session   *session.Service
	Audit     *audit.Logger
}

func NewRouter(d Dependencies) http.Handler {
	r := chi.NewRouter()

	// Strict Middleware Pipeline Order:
	// CorrelationID -> Recoverer -> SecurityHeaders -> CORS -> RateLimiter -> Auth -> RBAC -> Controller
	r.Use(middleware.CorrelationID)
	r.Use(chimw.Recoverer)
	r.Use(middleware.SecurityHeaders)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   d.Config.CORSAllowOrigins,
		AllowedMethods:   []string{"GET", "POST", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Accept-Language", "Authorization", "Content-Type", "X-Request-Id"},
		ExposedHeaders:   []string{"X-Request-Id"},
		AllowCredentials: true,
		MaxAge:           300,
	}))
	r.Use(middleware.RateLimit(d.Redis, "api_global", 120, time.Minute, d.Config.TrustedProxies))

	// Public health & OpenAPI endpoints
	r.Get("/health/live", d.Health.Live)
	r.Get("/health/ready", d.Health.Ready)
	if d.Config.AppEnv != "prod" && d.Config.AppEnv != "production" {
		r.Get("/api/doc.json", d.Health.OpenAPISpec)
	}

	r.Route("/api/v1", func(v1 chi.Router) {
		// Public Auth endpoints with tighter rate limits
		v1.Group(func(pub chi.Router) {
			pub.Post("/auth/register", d.Auth.Register)
			pub.With(middleware.RateLimit(d.Redis, "auth_login", 5, time.Minute, d.Config.TrustedProxies)).
				Post("/auth/login", d.Auth.Login)
			pub.With(middleware.RateLimit(d.Redis, "auth_refresh", 20, time.Minute, d.Config.TrustedProxies)).
				Post("/auth/refresh", d.Auth.Refresh)
			pub.Post("/auth/verify-email", d.Auth.VerifyEmail)
			pub.Post("/auth/password-reset/request", d.Auth.PasswordResetRequest)
			pub.Post("/auth/password-reset/confirm", d.Auth.PasswordResetConfirm)
		})

		// Authenticated endpoints (Deny-by-default)
		v1.Group(func(priv chi.Router) {
			priv.Use(middleware.Authenticate(d.JWT, d.Session, d.Access, d.Audit, d.Config.TrustedProxies))

			priv.Post("/auth/logout", d.Auth.Logout)
			priv.Get("/auth/me", d.Auth.Me)
			priv.Patch("/auth/me", d.Auth.UpdateMe)
			priv.Delete("/auth/me", d.Auth.AnonymizeMe)
			priv.Post("/auth/me/avatar", d.Auth.UploadAvatar)
			priv.Get("/auth/me/avatar", d.Auth.GetAvatar)
			priv.Post("/auth/change-password", d.Auth.ChangePassword)
			priv.Post("/auth/mfa/setup", d.Auth.MFASetup)
			priv.Post("/auth/mfa/verify", d.Auth.MFAVerify)

			// Sessions
			priv.Get("/sessions", func(w http.ResponseWriter, req *http.Request) {
				authCtx, _ := middleware.GetAuth(req.Context())
				d.Session.ListHandler(w, req, authCtx.UserID)
			})
			priv.Delete("/sessions/{id}", func(w http.ResponseWriter, req *http.Request) {
				authCtx, _ := middleware.GetAuth(req.Context())
				canRevokeAny := access.HasPermission(authCtx.Roles, authCtx.Permissions, "sessions:revoke_any")
				d.Session.RevokeOneHandler(w, req, authCtx.UserID, canRevokeAny)
			})
			priv.Delete("/sessions", func(w http.ResponseWriter, req *http.Request) {
				authCtx, _ := middleware.GetAuth(req.Context())
				_ = d.Session.RevokeAllForUser(req.Context(), authCtx.UserID)
				w.WriteHeader(http.StatusNoContent)
			})

			// RBAC Roles
			priv.With(middleware.RequirePermission("roles:read", d.Audit, d.Config.TrustedProxies)).
				Get("/roles", d.Access.ListRolesHandler)
			priv.With(middleware.RequirePermission("roles:write", d.Audit, d.Config.TrustedProxies)).
				Post("/roles", d.Access.CreateRoleHandler)

			// Admin Users
			priv.With(middleware.RequirePermission("users:read", d.Audit, d.Config.TrustedProxies)).
				Get("/admin/users", d.Auth.AdminListUsers)
			priv.With(middleware.RequirePermission("users:write", d.Audit, d.Config.TrustedProxies)).
				Post("/admin/users/{id}/reset-mfa", d.Auth.AdminResetMFA)
			priv.With(middleware.RequirePermission("users:write", d.Audit, d.Config.TrustedProxies)).
				Post("/admin/users/{id}/force-password-reset", d.Auth.AdminForcePasswordReset)

			// Audit Logs
			priv.With(middleware.RequirePermission("audit:read", d.Audit, d.Config.TrustedProxies)).
				Get("/audit-logs", d.Audit.ListHandler)
		})
	})

	return r
}
