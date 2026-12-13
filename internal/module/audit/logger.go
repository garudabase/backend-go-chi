package audit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	httputil "github.com/garudabase/backend-go-chi/internal/core/http"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

var sensitiveKeys = []string{"password", "token", "secret", "authorization", "cookie", "otp", "mfa_secret", "refresh"}

func MaskMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		lower := strings.ToLower(k)
		masked := false
		for _, s := range sensitiveKeys {
			if strings.Contains(lower, s) {
				masked = true
				break
			}
		}
		if masked {
			out[k] = "[REDACTED]"
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			out[k] = MaskMap(nested)
			continue
		}
		out[k] = v
	}
	return out
}

type LogRecord struct {
	Timestamp  string         `json:"timestamp"`
	Level      string         `json:"level"`
	Channel    string         `json:"channel"`
	Service    string         `json:"service"`
	Env        string         `json:"env"`
	TraceID    string         `json:"trace_id"`
	ActorID    string         `json:"actor_id,omitempty"`
	SessionID  string         `json:"session_id,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Event      string         `json:"event"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	Outcome    string         `json:"outcome"`
	Context    map[string]any `json:"context"`
}

type Logger struct {
	db      *pgxpool.Pool
	service string
	env     string
	out     io.Writer
}

func NewLogger(db *pgxpool.Pool, service, env string) *Logger {
	return &Logger{
		db:      db,
		service: service,
		env:     env,
		out:     os.Stdout,
	}
}

func (l *Logger) Log(ctx context.Context, level, channel, traceID, actorID, sessionID, ip, event, targetType, targetID, outcome string, extra map[string]any) {
	masked := MaskMap(extra)
	rec := LogRecord{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Level:      level,
		Channel:    channel,
		Service:    l.service,
		Env:        l.env,
		TraceID:    traceID,
		ActorID:    actorID,
		SessionID:  sessionID,
		IP:         ip,
		Event:      event,
		TargetType: targetType,
		TargetID:   targetID,
		Outcome:    outcome,
		Context:    masked,
	}
	if b, err := json.Marshal(rec); err == nil {
		_, _ = l.out.Write(append(b, '\n'))
	}

	if l.db != nil && (channel == "audit" || channel == "security") {
		ctxJSON, _ := json.Marshal(masked)
		id, _ := uuid.NewV7()
		_, _ = l.db.Exec(
			ctx,
			`INSERT INTO audit_logs (id, trace_id, actor_id, session_id, ip_address, event, target_type, target_id, outcome, context, created_at)
			 VALUES ($1, $2, NULLIF($3,''), NULLIF($4,''), NULLIF($5,''), $6, $7, $8, $9, $10, NOW())`,
			id, traceID, actorID, sessionID, ip, event, targetType, targetID, outcome, ctxJSON,
		)
	}
}

func (l *Logger) ListHandler(w http.ResponseWriter, r *http.Request) {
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
	if err := l.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM audit_logs`).Scan(&total); err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}

	rows, err := l.db.Query(
		r.Context(),
		`SELECT id::text, trace_id, COALESCE(actor_id,''), COALESCE(ip_address,''), event, target_type, target_id, outcome, created_at
		 FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2`,
		perPage, offset,
	)
	if err != nil {
		httputil.WriteProblem(w, r, http.StatusInternalServerError, "internal.error")
		return
	}
	defer rows.Close()

	type item struct {
		ID         string `json:"id"`
		TraceID    string `json:"trace_id"`
		ActorID    string `json:"actor_id"`
		IPAddress  string `json:"ip_address"`
		Event      string `json:"event"`
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
		Outcome    string `json:"outcome"`
		CreatedAt  string `json:"created_at"`
	}
	items := make([]item, 0)
	for rows.Next() {
		var it item
		var created time.Time
		if err := rows.Scan(&it.ID, &it.TraceID, &it.ActorID, &it.IPAddress, &it.Event, &it.TargetType, &it.TargetID, &it.Outcome, &created); err != nil {
			continue
		}
		it.CreatedAt = created.UTC().Format(time.RFC3339)
		items = append(items, it)
	}

	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"meta": map[string]any{
			"page":        page,
			"per_page":    perPage,
			"total":       total,
			"total_pages": totalPages,
		},
	})
}
