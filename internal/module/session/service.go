package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	httputil "github.com/garudabase/backend-go-chi/internal/core/http"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

var ErrReuseDetected = errors.New("refresh token reuse detected")
var ErrInvalidRefresh = errors.New("invalid or expired refresh token")

type Service struct {
	db         *pgxpool.Pool
	redis      *redis.Client
	refreshTTL time.Duration
}

func NewService(db *pgxpool.Pool, redisClient *redis.Client, refreshTTLSeconds int) *Service {
	return &Service{
		db:         db,
		redis:      redisClient,
		refreshTTL: time.Duration(refreshTTLSeconds) * time.Second,
	}
}

func HashRefreshToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Service) Create(ctx context.Context, userID, ip, userAgent string) (string, string, error) {
	sid, _ := uuid.NewV7()
	rawRefresh, err := generateOpaqueToken()
	if err != nil {
		return "", "", err
	}
	hash := HashRefreshToken(rawRefresh)
	expiresAt := time.Now().UTC().Add(s.refreshTTL)

	_, err = s.db.Exec(
		ctx,
		`INSERT INTO user_sessions (id, user_id, refresh_token_hash, ip_address, user_agent, expires_at, last_seen_at, created_at)
		 VALUES ($1, $2, $3, NULLIF($4,''), NULLIF($5,''), $6, NOW(), NOW())`,
		sid, userID, hash, ip, userAgent, expiresAt,
	)
	if err != nil {
		return "", "", err
	}
	if s.redis != nil {
		_ = s.redis.Set(ctx, "session:active:"+sid.String(), userID, s.refreshTTL).Err()
	}
	return sid.String(), rawRefresh, nil
}

func (s *Service) IsActive(ctx context.Context, sessionID string) bool {
	if s.redis != nil {
		if revoked, _ := s.redis.Exists(ctx, "session:revoked:"+sessionID).Result(); revoked > 0 {
			return false
		}
		if active, _ := s.redis.Exists(ctx, "session:active:"+sessionID).Result(); active > 0 {
			return true
		}
	}
	var isActive bool
	err := s.db.QueryRow(
		ctx,
		`SELECT revoked_at IS NULL AND expires_at > NOW() FROM user_sessions WHERE id = $1`,
		sessionID,
	).Scan(&isActive)
	return err == nil && isActive
}

func (s *Service) Rotate(ctx context.Context, rawRefreshToken string) (string, string, string, string, error) {
	hash := HashRefreshToken(rawRefreshToken)

	// Check if already rotated (reuse detection)
	if s.redis != nil {
		if usedSessionID, err := s.redis.Get(ctx, "refresh:used:"+hash).Result(); err == nil && usedSessionID != "" {
			_ = s.Revoke(ctx, usedSessionID)
			return "", "", "", "", ErrReuseDetected
		}
	}

	var sid, userID, email string
	var revokedAt *time.Time
	var expiresAt time.Time
	err := s.db.QueryRow(ctx, `
		SELECT us.id::text, us.user_id::text, u.email, us.revoked_at, us.expires_at
		FROM user_sessions us
		JOIN users u ON u.id = us.user_id
		WHERE us.refresh_token_hash = $1`, hash,
	).Scan(&sid, &userID, &email, &revokedAt, &expiresAt)
	if err != nil || revokedAt != nil || time.Now().UTC().After(expiresAt) {
		return "", "", "", "", ErrInvalidRefresh
	}

	newRefresh, err := generateOpaqueToken()
	if err != nil {
		return "", "", "", "", err
	}
	newHash := HashRefreshToken(newRefresh)

	if s.redis != nil {
		_ = s.redis.Set(ctx, "refresh:used:"+hash, sid, s.refreshTTL).Err()
	}

	_, err = s.db.Exec(
		ctx,
		`UPDATE user_sessions SET refresh_token_hash = $1, last_seen_at = NOW() WHERE id = $2`,
		newHash, sid,
	)
	if err != nil {
		return "", "", "", "", err
	}
	return userID, email, sid, newRefresh, nil
}

func (s *Service) Revoke(ctx context.Context, sessionID string) error {
	_, err := s.db.Exec(ctx, `UPDATE user_sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, sessionID)
	if s.redis != nil {
		_ = s.redis.Del(ctx, "session:active:"+sessionID).Err()
		_ = s.redis.Set(ctx, "session:revoked:"+sessionID, "1", s.refreshTTL).Err()
	}
	return err
}

func (s *Service) RevokeAllForUser(ctx context.Context, userID string) error {
	rows, err := s.db.Query(ctx, `UPDATE user_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id::text`, userID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		if rows.Scan(&sid) == nil && s.redis != nil {
			_ = s.redis.Del(ctx, "session:active:"+sid).Err()
			_ = s.redis.Set(ctx, "session:revoked:"+sid, "1", s.refreshTTL).Err()
		}
	}
	return nil
}

func (s *Service) PurgeOld(ctx context.Context, days int) (int64, error) {
	tag, err := s.db.Exec(
		ctx,
		`DELETE FROM user_sessions WHERE (expires_at < NOW() - ($1 || ' days')::interval) OR (revoked_at IS NOT NULL AND revoked_at < NOW() - ($1 || ' days')::interval)`,
		days,
	)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *Service) ListHandler(w http.ResponseWriter, r *http.Request, userID string) {
	rows, err := s.db.Query(r.Context(), `
		SELECT id::text, COALESCE(ip_address,''), COALESCE(user_agent,''), last_seen_at, expires_at
		FROM user_sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
		ORDER BY last_seen_at DESC`, userID)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	defer rows.Close()

	type item struct {
		ID         string `json:"id"`
		IPAddress  string `json:"ip_address"`
		UserAgent  string `json:"user_agent"`
		LastSeenAt string `json:"last_seen_at"`
		ExpiresAt  string `json:"expires_at"`
	}
	items := make([]item, 0)
	for rows.Next() {
		var it item
		var lastSeen, expires time.Time
		if rows.Scan(&it.ID, &it.IPAddress, &it.UserAgent, &lastSeen, &expires) == nil {
			it.LastSeenAt = lastSeen.UTC().Format(time.RFC3339)
			it.ExpiresAt = expires.UTC().Format(time.RFC3339)
			items = append(items, it)
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"sessions": items})
}

func (s *Service) RevokeOneHandler(w http.ResponseWriter, r *http.Request, userID string, canRevokeAny bool) {
	targetID := chi.URLParam(r, "id")
	var ownerID string
	err := s.db.QueryRow(r.Context(), `SELECT user_id::text FROM user_sessions WHERE id = $1`, targetID).Scan(&ownerID)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusNotFound, "session.not_found")
		return
	}
	if ownerID != userID && !canRevokeAny {
		httputil.WriteProblem(w, r, http.StatusForbidden, "rbac.forbidden")
		return
	}
	_ = s.Revoke(r.Context(), targetID)
	w.WriteHeader(http.StatusNoContent)
}
