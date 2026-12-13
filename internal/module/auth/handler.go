package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/garudabase/backend-go-chi/internal/config"
	"github.com/garudabase/backend-go-chi/internal/core/crypto"
	httputil "github.com/garudabase/backend-go-chi/internal/core/http"
	"github.com/garudabase/backend-go-chi/internal/core/storage"
	"github.com/garudabase/backend-go-chi/internal/module/access"
	"github.com/garudabase/backend-go-chi/internal/module/audit"
	"github.com/garudabase/backend-go-chi/internal/module/middleware"
	"github.com/garudabase/backend-go-chi/internal/module/session"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

type Handler struct {
	cfg       config.Config
	db        *pgxpool.Pool
	redis     *redis.Client
	jwt       *crypto.JWTManager
	secretBox *crypto.SecretBox
	sessions  *session.Service
	access    *access.Service
	audit     *audit.Logger
	store     storage.Store
}

func NewHandler(
	cfg config.Config,
	db *pgxpool.Pool,
	redisClient *redis.Client,
	jwtMgr *crypto.JWTManager,
	secretBox *crypto.SecretBox,
	sessions *session.Service,
	accessSvc *access.Service,
	auditLogger *audit.Logger,
	store storage.Store,
) *Handler {
	return &Handler{
		cfg:       cfg,
		db:        db,
		redis:     redisClient,
		jwt:       jwtMgr,
		secretBox: secretBox,
		sessions:  sessions,
		access:    accessSvc,
		audit:     auditLogger,
		store:     store,
	}
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string  `json:"email"`
		Password string  `json:"password"`
		FullName *string `json:"fullName"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "validation.failed")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if _, err := mail.ParseAddress(email); err != nil || len(email) > 180 {
		httputil.WriteProblem(w, r, http.StatusUnprocessableEntity, "validation.failed", httputil.ValidationError{
			Field: "email", Code: "invalid_email", Message: "Must be a valid email address.",
		})
		return
	}
	if len(req.Password) < 12 {
		httputil.WriteProblem(w, r, http.StatusUnprocessableEntity, "validation.failed", httputil.ValidationError{
			Field: "password", Code: "min_length", Message: "Password must be at least 12 characters.",
		})
		return
	}

	var exists bool
	_ = h.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, email).Scan(&exists)
	if exists {
		httputil.WriteProblem(w, r, http.StatusConflict, "auth.email_exists")
		return
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	uid, _ := uuid.NewV7()
	var fullName *string
	if req.FullName != nil && strings.TrimSpace(*req.FullName) != "" {
		trimmed := strings.TrimSpace(*req.FullName)
		fullName = &trimmed
	}

	if _, err := h.db.Exec(
		r.Context(),
		`INSERT INTO users (id, email, full_name, password_hash, status, mfa_enabled, failed_login_attempts, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, 'active', FALSE, 0, NOW(), NOW())`,
		uid, email, fullName, hash,
	); err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	// Assign ROLE_USER if seeded
	var userRoleID uuid.UUID
	if h.db.QueryRow(r.Context(), `SELECT id FROM roles WHERE name = 'ROLE_USER'`).Scan(&userRoleID) == nil {
		_, _ = h.db.Exec(r.Context(), `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, uid, userRoleID)
	}

	// Optional email verification token in Redis
	if h.redis != nil {
		if rawToken, err := randomHex(24); err == nil {
			tokenHash := sha256Hex(rawToken)
			_ = h.redis.Set(r.Context(), "email_verify:"+tokenHash, uid.String(), 24*time.Hour).Err()
			h.sendMailBestEffort(email, "Verify your GarudaBase account", "Verification token: "+rawToken)
		}
	}

	h.audit.Log(r.Context(), "INFO", "audit", middleware.GetTraceID(r.Context()), uid.String(), "", middleware.ClientIP(r, h.cfg.TrustedProxies), "auth.register", "user", uid.String(), "success", nil)

	httputil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":    uid.String(),
		"email": email,
	})
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string  `json:"email"`
		Password string  `json:"password"`
		MFACode  *string `json:"mfaCode"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "validation.failed")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	ip := middleware.ClientIP(r, h.cfg.TrustedProxies)
	traceID := middleware.GetTraceID(r.Context())

	var uid, passwordHash, status string
	var mfaEnabled bool
	var mfaSecretEnc *string
	var failedAttempts int
	var lockedUntil *time.Time

	err := h.db.QueryRow(
		r.Context(),
		`SELECT id::text, password_hash, status, mfa_enabled, mfa_secret, failed_login_attempts, locked_until
		 FROM users WHERE email = $1`, email,
	).Scan(&uid, &passwordHash, &status, &mfaEnabled, &mfaSecretEnc, &failedAttempts, &lockedUntil)
	if err != nil {
		h.audit.Log(r.Context(), "WARN", "security", traceID, "", "", ip, "auth.login.failure", "user", email, "invalid_credentials", nil)
		httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.invalid_credentials")
		return
	}

	if lockedUntil != nil && time.Now().UTC().Before(*lockedUntil) {
		h.audit.Log(r.Context(), "WARN", "security", traceID, uid, "", ip, "auth.login.failure", "user", uid, "account_locked", nil)
		httputil.WriteProblem(w, r, http.StatusTooManyRequests, "auth.account_locked")
		return
	}

	if status != "active" {
		httputil.WriteProblem(w, r, http.StatusForbidden, "auth.account_inactive")
		return
	}

	if !crypto.VerifyPassword(req.Password, passwordHash) {
		failedAttempts++
		if failedAttempts >= 5 {
			_, _ = h.db.Exec(r.Context(), `UPDATE users SET failed_login_attempts = $1, locked_until = NOW() + interval '15 minutes' WHERE id = $2`, failedAttempts, uid)
		} else {
			_, _ = h.db.Exec(r.Context(), `UPDATE users SET failed_login_attempts = $1 WHERE id = $2`, failedAttempts, uid)
		}
		h.audit.Log(r.Context(), "WARN", "security", traceID, uid, "", ip, "auth.login.failure", "user", uid, "invalid_credentials", nil)
		httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.invalid_credentials")
		return
	}

	if mfaEnabled {
		code := ""
		if req.MFACode != nil {
			code = strings.TrimSpace(*req.MFACode)
		}
		valid := false
		if code != "" && mfaSecretEnc != nil {
			if plainSecret, decErr := h.secretBox.Decrypt(*mfaSecretEnc); decErr == nil {
				valid = totp.Validate(code, plainSecret)
			}
		}
		if !valid {
			h.audit.Log(r.Context(), "WARN", "security", traceID, uid, "", ip, "auth.login.failure", "user", uid, "mfa_required", nil)
			httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.mfa_required")
			return
		}
	}

	_, _ = h.db.Exec(r.Context(), `UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1`, uid)

	sid, refreshToken, err := h.sessions.Create(r.Context(), uid, ip, r.UserAgent())
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	accessToken, err := h.jwt.SignAccessToken(uid, email, sid)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	h.audit.Log(r.Context(), "INFO", "security", traceID, uid, sid, ip, "auth.login.success", "user", uid, "success", nil)

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    h.cfg.JWTAccessTTLSeconds,
		"session_id":    sid,
	})
}

func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refreshToken"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.RefreshToken) == "" {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "validation.failed")
		return
	}

	userID, email, sid, newRefresh, err := h.sessions.Rotate(r.Context(), strings.TrimSpace(req.RefreshToken))
	if err != nil {
		if errors.Is(err, session.ErrReuseDetected) {
			h.audit.Log(r.Context(), "CRITICAL", "security", middleware.GetTraceID(r.Context()), "", "", middleware.ClientIP(r, h.cfg.TrustedProxies), "auth.refresh.reuse_detected", "session", "", "revoked", nil)
		}
		httputil.WriteProblem(w, r, http.StatusUnauthorized, "auth.invalid_token")
		return
	}

	accessToken, err := h.jwt.SignAccessToken(userID, email, sid)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"refresh_token": newRefresh,
		"token_type":    "Bearer",
		"expires_in":    h.cfg.JWTAccessTTLSeconds,
		"session_id":    sid,
	})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	_ = h.sessions.Revoke(r.Context(), authCtx.SessionID)
	h.audit.Log(r.Context(), "INFO", "security", middleware.GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, middleware.ClientIP(r, h.cfg.TrustedProxies), "auth.logout", "session", authCtx.SessionID, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	var email, status string
	var fullName, avatarPath *string
	var mfaEnabled bool
	var emailVerifiedAt *time.Time

	err := h.db.QueryRow(
		r.Context(),
		`SELECT email, full_name, avatar_path, status, mfa_enabled, email_verified_at FROM users WHERE id = $1`,
		authCtx.UserID,
	).Scan(&email, &fullName, &avatarPath, &status, &mfaEnabled, &emailVerifiedAt)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusNotFound, "auth.user_not_found")
		return
	}

	var avatarURL *string
	if avatarPath != nil && *avatarPath != "" {
		u := "/api/v1/auth/me/avatar"
		avatarURL = &u
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":             authCtx.UserID,
		"email":          email,
		"full_name":      fullName,
		"avatar_url":     avatarURL,
		"status":         status,
		"mfa_enabled":    mfaEnabled,
		"email_verified": emailVerifiedAt != nil,
		"roles":          authCtx.Roles,
		"permissions":    authCtx.Permissions,
	})
}

func (h *Handler) UpdateMe(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	var req struct {
		FullName *string `json:"fullName"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "validation.failed")
		return
	}

	var fullName *string
	if req.FullName != nil {
		trimmed := strings.TrimSpace(*req.FullName)
		if len(trimmed) > 120 {
			httputil.WriteProblem(w, r, http.StatusUnprocessableEntity, "validation.failed")
			return
		}
		if trimmed != "" {
			fullName = &trimmed
		}
	}

	var status string
	if err := h.db.QueryRow(
		r.Context(),
		`UPDATE users SET full_name = $1, updated_at = NOW() WHERE id = $2 RETURNING status`,
		fullName, authCtx.UserID,
	).Scan(&status); err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":        authCtx.UserID,
		"email":     authCtx.Email,
		"full_name": fullName,
		"status":    status,
	})
}

func (h *Handler) UploadAvatar(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, storage.MaxAvatarBytes+4096)
	if err := r.ParseMultipartForm(storage.MaxAvatarBytes); err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "storage.invalid_file")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "storage.invalid_file")
		return
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, storage.MaxAvatarBytes+1))
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "storage.invalid_file")
		return
	}
	_, ext, err := storage.ValidateImage(data)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "storage.invalid_file")
		return
	}

	var oldPath *string
	_ = h.db.QueryRow(r.Context(), `SELECT avatar_path FROM users WHERE id = $1`, authCtx.UserID).Scan(&oldPath)

	key := fmt.Sprintf("avatars/%s/%d%s", authCtx.UserID, time.Now().UnixNano(), ext)
	if err := h.store.Put(key, data); err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	if _, err := h.db.Exec(r.Context(), `UPDATE users SET avatar_path = $1, updated_at = NOW() WHERE id = $2`, key, authCtx.UserID); err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	if oldPath != nil && *oldPath != "" && *oldPath != key {
		_ = h.store.Delete(*oldPath)
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"avatar_url": "/api/v1/auth/me/avatar",
	})
}

func (h *Handler) GetAvatar(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	var avatarPath *string
	if err := h.db.QueryRow(r.Context(), `SELECT avatar_path FROM users WHERE id = $1`, authCtx.UserID).Scan(&avatarPath); err != nil || avatarPath == nil || *avatarPath == "" {
		httputil.WriteProblem(w, r, http.StatusNotFound, "storage.not_found")
		return
	}
	data, mimeType, err := h.store.Get(*avatarPath)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusNotFound, "storage.not_found")
		return
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil || len(req.NewPassword) < 12 {
		httputil.WriteProblem(w, r, http.StatusUnprocessableEntity, "validation.failed")
		return
	}

	var currentHash string
	if err := h.db.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, authCtx.UserID).Scan(&currentHash); err != nil {
		httputil.WriteProblem(w, r, http.StatusNotFound, "auth.user_not_found")
		return
	}
	if !crypto.VerifyPassword(req.CurrentPassword, currentHash) {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.invalid_password")
		return
	}
	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	_, _ = h.db.Exec(r.Context(), `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, newHash, authCtx.UserID)
	h.audit.Log(r.Context(), "INFO", "audit", middleware.GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, middleware.ClientIP(r, h.cfg.TrustedProxies), "auth.password.changed", "user", authCtx.UserID, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AnonymizeMe(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	anonEmail := fmt.Sprintf("anonymized-%s@deleted.local", authCtx.UserID)
	randomHash, _ := crypto.HashPassword(authCtx.UserID + "-" + time.Now().String())
	_, _ = h.db.Exec(
		r.Context(),
		`UPDATE users SET email = $1, full_name = NULL, avatar_path = NULL, password_hash = $2, status = 'anonymized', mfa_enabled = FALSE, mfa_secret = NULL, updated_at = NOW() WHERE id = $3`,
		anonEmail, randomHash, authCtx.UserID,
	)
	_ = h.sessions.RevokeAllForUser(r.Context(), authCtx.UserID)
	h.audit.Log(r.Context(), "INFO", "audit", middleware.GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, middleware.ClientIP(r, h.cfg.TrustedProxies), "auth.account.anonymized", "user", authCtx.UserID, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) MFASetup(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "GarudaBase",
		AccountName: authCtx.Email,
	})
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	encSecret, err := h.secretBox.Encrypt(key.Secret())
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	if h.redis != nil {
		_ = h.redis.Set(r.Context(), "mfa:pending:"+authCtx.UserID, encSecret, 10*time.Minute).Err()
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"secret":           key.Secret(),
		"provisioning_uri": key.URL(),
	})
}

func (h *Handler) MFAVerify(w http.ResponseWriter, r *http.Request) {
	authCtx, _ := middleware.GetAuth(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.Code) == "" {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.mfa_invalid")
		return
	}

	var encSecret string
	isPending := false
	if h.redis != nil {
		if pending, err := h.redis.Get(r.Context(), "mfa:pending:"+authCtx.UserID).Result(); err == nil && pending != "" {
			encSecret = pending
			isPending = true
		}
	}
	if encSecret == "" {
		var dbSecret *string
		_ = h.db.QueryRow(r.Context(), `SELECT mfa_secret FROM users WHERE id = $1`, authCtx.UserID).Scan(&dbSecret)
		if dbSecret != nil {
			encSecret = *dbSecret
		}
	}
	if encSecret == "" {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.mfa_invalid")
		return
	}

	plainSecret, err := h.secretBox.Decrypt(encSecret)
	if err != nil || !totp.Validate(strings.TrimSpace(req.Code), plainSecret) {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.mfa_invalid")
		return
	}

	if isPending {
		_, _ = h.db.Exec(r.Context(), `UPDATE users SET mfa_enabled = TRUE, mfa_secret = $1, updated_at = NOW() WHERE id = $2`, encSecret, authCtx.UserID)
		if h.redis != nil {
			_ = h.redis.Del(r.Context(), "mfa:pending:"+authCtx.UserID).Err()
		}
		h.audit.Log(r.Context(), "INFO", "audit", middleware.GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, middleware.ClientIP(r, h.cfg.TrustedProxies), "auth.mfa.enabled", "user", authCtx.UserID, "success", nil)
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

func (h *Handler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.Token) == "" || h.redis == nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.invalid_verify_token")
		return
	}
	key := "email_verify:" + sha256Hex(strings.TrimSpace(req.Token))
	uid, err := h.redis.Get(r.Context(), key).Result()
	if err != nil || uid == "" {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.invalid_verify_token")
		return
	}
	_ = h.redis.Del(r.Context(), key).Err()
	_, _ = h.db.Exec(r.Context(), `UPDATE users SET email_verified_at = NOW(), updated_at = NOW() WHERE id = $1`, uid)
	httputil.WriteJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

func (h *Handler) PasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	_ = httputil.DecodeJSON(r, &req)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email != "" && h.redis != nil {
		var uid string
		if h.db.QueryRow(r.Context(), `SELECT id::text FROM users WHERE email = $1`, email).Scan(&uid) == nil {
			if rawToken, err := randomHex(24); err == nil {
				_ = h.redis.Set(r.Context(), "pw_reset:"+sha256Hex(rawToken), uid, 30*time.Minute).Err()
				h.sendMailBestEffort(email, "GarudaBase Password Reset", "Reset token: "+rawToken)
			}
		}
	}
	httputil.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (h *Handler) PasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"newPassword"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil || len(req.NewPassword) < 12 || h.redis == nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.invalid_reset_token")
		return
	}
	key := "pw_reset:" + sha256Hex(strings.TrimSpace(req.Token))
	uid, err := h.redis.Get(r.Context(), key).Result()
	if err != nil || uid == "" {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "auth.invalid_reset_token")
		return
	}
	_ = h.redis.Del(r.Context(), key).Err()
	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	_, _ = h.db.Exec(r.Context(), `UPDATE users SET password_hash = $1, failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $2`, hash, uid)
	_ = h.sessions.RevokeAllForUser(r.Context(), uid)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AdminListUsers(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if perPage < 1 || perPage > 100 {
		perPage = 20
	}
	offset := (page - 1) * perPage

	var total int
	_ = h.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM users`).Scan(&total)

	rows, err := h.db.Query(r.Context(), `
		SELECT u.id::text, u.email, u.full_name, u.status, u.mfa_enabled, u.email_verified_at,
		       COALESCE(ARRAY_AGG(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '{}')
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.id
		LEFT JOIN roles r ON r.id = ur.role_id
		GROUP BY u.id
		ORDER BY u.created_at DESC
		LIMIT $1 OFFSET $2`, perPage, offset)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	defer rows.Close()

	type item struct {
		ID            string   `json:"id"`
		Email         string   `json:"email"`
		FullName      *string  `json:"full_name"`
		Status        string   `json:"status"`
		MFAEnabled    bool     `json:"mfa_enabled"`
		EmailVerified bool     `json:"email_verified"`
		Roles         []string `json:"roles"`
	}
	users := make([]item, 0)
	for rows.Next() {
		var u item
		var verifiedAt *time.Time
		if rows.Scan(&u.ID, &u.Email, &u.FullName, &u.Status, &u.MFAEnabled, &verifiedAt, &u.Roles) == nil {
			u.EmailVerified = verifiedAt != nil
			users = append(users, u)
		}
	}

	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"users": users,
		"meta": map[string]any{
			"page":        page,
			"per_page":    perPage,
			"total":       total,
			"total_pages": totalPages,
		},
	})
}

func (h *Handler) AdminResetMFA(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tag, err := h.db.Exec(r.Context(), `UPDATE users SET mfa_enabled = FALSE, mfa_secret = NULL, updated_at = NOW() WHERE id = $1`, targetID)
	if err != nil || tag.RowsAffected() == 0 {
		httputil.WriteProblem(w, r, http.StatusNotFound, "auth.user_not_found")
		return
	}
	_ = h.sessions.RevokeAllForUser(r.Context(), targetID)
	authCtx, _ := middleware.GetAuth(r.Context())
	h.audit.Log(r.Context(), "INFO", "audit", middleware.GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, middleware.ClientIP(r, h.cfg.TrustedProxies), "admin.user.reset_mfa", "user", targetID, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AdminForcePasswordReset(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	var email string
	if err := h.db.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, targetID).Scan(&email); err != nil {
		httputil.WriteProblem(w, r, http.StatusNotFound, "auth.user_not_found")
		return
	}
	randomPw, _ := randomHex(24)
	hash, _ := crypto.HashPassword(randomPw)
	_, _ = h.db.Exec(r.Context(), `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, hash, targetID)
	_ = h.sessions.RevokeAllForUser(r.Context(), targetID)
	if h.redis != nil {
		if rawToken, err := randomHex(24); err == nil {
			_ = h.redis.Set(r.Context(), "pw_reset:"+sha256Hex(rawToken), targetID, 30*time.Minute).Err()
			h.sendMailBestEffort(email, "GarudaBase Forced Password Reset", "Reset token: "+rawToken)
		}
	}
	authCtx, _ := middleware.GetAuth(r.Context())
	h.audit.Log(r.Context(), "INFO", "audit", middleware.GetTraceID(r.Context()), authCtx.UserID, authCtx.SessionID, middleware.ClientIP(r, h.cfg.TrustedProxies), "admin.user.force_password_reset", "user", targetID, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) sendMailBestEffort(to, subject, body string) {
	addr := fmt.Sprintf("%s:%d", h.cfg.SMTPHost, h.cfg.SMTPPort)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\n", h.cfg.MailFrom, to, subject, body)
	_ = smtp.SendMail(addr, nil, h.cfg.MailFrom, []string{to}, []byte(msg))
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
