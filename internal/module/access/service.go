package access

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	httputil "github.com/garudabase/backend-go-chi/internal/core/http"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type Service struct {
	db    *pgxpool.Pool
	redis *redis.Client
}

func NewService(db *pgxpool.Pool, redisClient *redis.Client) *Service {
	return &Service{db: db, redis: redisClient}
}

func (s *Service) ResolveUserAccess(ctx context.Context, userID string) ([]string, []string, error) {
	cacheKey := "rbac:user:" + userID
	if s.redis != nil {
		if raw, err := s.redis.Get(ctx, cacheKey).Result(); err == nil {
			var cached struct {
				Roles       []string `json:"roles"`
				Permissions []string `json:"permissions"`
			}
			if json.Unmarshal([]byte(raw), &cached) == nil {
				return cached.Roles, cached.Permissions, nil
			}
		}
	}

	roleRows, err := s.db.Query(ctx, `
		SELECT r.name FROM roles r
		JOIN user_roles ur ON ur.role_id = r.id
		WHERE ur.user_id = $1 ORDER BY r.name`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer roleRows.Close()

	roles := make([]string, 0)
	for roleRows.Next() {
		var name string
		if roleRows.Scan(&name) == nil {
			roles = append(roles, name)
		}
	}

	permRows, err := s.db.Query(ctx, `
		SELECT DISTINCT p.code FROM permissions p
		JOIN role_permissions rp ON rp.permission_id = p.id
		JOIN user_roles ur ON ur.role_id = rp.role_id
		WHERE ur.user_id = $1 ORDER BY p.code`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer permRows.Close()

	perms := make([]string, 0)
	for permRows.Next() {
		var code string
		if permRows.Scan(&code) == nil {
			perms = append(perms, code)
		}
	}

	if s.redis != nil {
		if b, err := json.Marshal(map[string]any{"roles": roles, "permissions": perms}); err == nil {
			_ = s.redis.Set(ctx, cacheKey, b, 5*time.Minute).Err()
		}
	}
	return roles, perms, nil
}

func HasPermission(roles, permissions []string, required string) bool {
	for _, r := range roles {
		if r == "ROLE_SUPER_ADMIN" {
			return true
		}
	}
	for _, p := range permissions {
		if p == required {
			return true
		}
	}
	return false
}

func (s *Service) SeedRBAC(ctx context.Context) error {
	perms := map[string]string{
		"users:read":          "Read user accounts",
		"users:write":         "Manage user accounts, MFA, and password resets",
		"roles:read":          "List roles and permissions",
		"roles:write":         "Create and modify roles",
		"audit:read":          "Read security and audit logs",
		"sessions:revoke_any": "Revoke any user session",
	}

	permIDs := make(map[string]uuid.UUID, len(perms))
	for code, desc := range perms {
		var id uuid.UUID
		err := s.db.QueryRow(ctx, `SELECT id FROM permissions WHERE code = $1`, code).Scan(&id)
		if err != nil {
			id, _ = uuid.NewV7()
			_, err = s.db.Exec(ctx, `INSERT INTO permissions (id, code, description) VALUES ($1, $2, $3)`, id, code, desc)
			if err != nil {
				return err
			}
		}
		permIDs[code] = id
	}

	roleDefs := []struct {
		Name  string
		Desc  string
		Perms []string
	}{
		{"ROLE_SUPER_ADMIN", "Full unrestricted system access", []string{"users:read", "users:write", "roles:read", "roles:write", "audit:read", "sessions:revoke_any"}},
		{"ROLE_ADMIN", "Administrative access", []string{"users:read", "users:write", "roles:read", "audit:read"}},
		{"ROLE_USER", "Standard authenticated user", nil},
	}

	for _, rd := range roleDefs {
		var roleID uuid.UUID
		err := s.db.QueryRow(ctx, `SELECT id FROM roles WHERE name = $1`, rd.Name).Scan(&roleID)
		if err != nil {
			roleID, _ = uuid.NewV7()
			_, err = s.db.Exec(ctx, `INSERT INTO roles (id, name, description, is_system) VALUES ($1, $2, $3, true)`, roleID, rd.Name, rd.Desc)
			if err != nil {
				return err
			}
		}
		for _, pCode := range rd.Perms {
			_, _ = s.db.Exec(ctx, `INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, roleID, permIDs[pCode])
		}
	}
	return nil
}

func (s *Service) ListRolesHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(r.Context(), `
		SELECT r.id::text, r.name, r.description, r.is_system,
		       COALESCE(ARRAY_AGG(p.code ORDER BY p.code) FILTER (WHERE p.code IS NOT NULL), '{}')
		FROM roles r
		LEFT JOIN role_permissions rp ON rp.role_id = r.id
		LEFT JOIN permissions p ON p.id = rp.permission_id
		GROUP BY r.id, r.name, r.description, r.is_system
		ORDER BY r.name`)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	defer rows.Close()

	type roleDTO struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		IsSystem    bool     `json:"is_system"`
		Permissions []string `json:"permissions"`
	}
	roles := make([]roleDTO, 0)
	for rows.Next() {
		var item roleDTO
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.IsSystem, &item.Permissions); err != nil {
			continue
		}
		roles = append(roles, item)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"roles": roles})
}

func (s *Service) CreateRoleHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := httputil.DecodeJSON(r, &req); err != nil {
		httputil.WriteProblem(w, r, http.StatusBadRequest, "validation.failed")
		return
	}
	name := strings.ToUpper(strings.TrimSpace(req.Name))
	if len(name) < 3 {
		httputil.WriteProblem(w, r, http.StatusUnprocessableEntity, "validation.failed", httputil.ValidationError{
			Field: "name", Code: "min_length", Message: "Role name must be at least 3 characters.",
		})
		return
	}

	var exists bool
	_ = s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM roles WHERE name = $1)`, name).Scan(&exists)
	if exists {
		httputil.WriteProblem(w, r, http.StatusConflict, "role.exists")
		return
	}

	id, _ := uuid.NewV7()
	if _, err := s.db.Exec(r.Context(), `INSERT INTO roles (id, name, description, is_system) VALUES ($1, $2, $3, false)`, id, name, strings.TrimSpace(req.Description)); err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	for _, pCode := range req.Permissions {
		var pid uuid.UUID
		if err := s.db.QueryRow(r.Context(), `SELECT id FROM permissions WHERE code = $1`, strings.TrimSpace(pCode)).Scan(&pid); err == nil {
			_, _ = s.db.Exec(r.Context(), `INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, pid)
		}
	}

	httputil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":          id.String(),
		"name":        name,
		"description": strings.TrimSpace(req.Description),
		"is_system":   false,
	})
}
