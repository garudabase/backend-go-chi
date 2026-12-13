package httputil

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/garudabase/backend-go-chi/internal/core/i18n"
)

type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ProblemDetails struct {
	Type      string            `json:"type"`
	Title     string            `json:"title"`
	Status    int               `json:"status"`
	ErrorCode string            `json:"error_code"`
	Detail    string            `json:"detail"`
	Instance  string            `json:"instance"`
	TraceID   string            `json:"trace_id"`
	Errors    []ValidationError `json:"errors"`
}

func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status == http.StatusNoContent || payload == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func WriteProblem(w http.ResponseWriter, r *http.Request, status int, errorCode string, validationErrors ...ValidationError) {
	locale := i18n.ResolveLocale(r.Header.Get("Accept-Language"))
	traceID := w.Header().Get("X-Request-Id")
	if validationErrors == nil {
		validationErrors = []ValidationError{}
	}

	problem := ProblemDetails{
		Type:      fmt.Sprintf("https://garudabase.dev/errors/%d", status),
		Title:     http.StatusText(status),
		Status:    status,
		ErrorCode: errorCode,
		Detail:    i18n.Translate(locale, errorCode),
		Instance:  r.URL.Path,
		TraceID:   traceID,
		Errors:    validationErrors,
	}

	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem)
}

func DecodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20) // 1MB cap
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}
