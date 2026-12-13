package audit_test

import (
	"testing"

	"github.com/garudabase/backend-go-chi/internal/module/audit"
)

func TestMaskMapRedactsSensitiveFieldsRecursively(t *testing.T) {
	in := map[string]any{
		"email":         "user@garudabase.dev",
		"password":      "Secret123!",
		"authorization": "Bearer abc.def",
		"nested": map[string]any{
			"refreshToken": "tok-123",
			"mfa_secret":   "JBSWY3DPEHPK3PXP",
			"safe":         "ok",
		},
	}

	out := audit.MaskMap(in)
	if out["email"] != "user@garudabase.dev" {
		t.Fatalf("unexpected email: %v", out["email"])
	}
	if out["password"] != "[REDACTED]" || out["authorization"] != "[REDACTED]" {
		t.Fatalf("expected top-level secrets redacted: %+v", out)
	}
	nested := out["nested"].(map[string]any)
	if nested["refreshToken"] != "[REDACTED]" || nested["mfa_secret"] != "[REDACTED]" || nested["safe"] != "ok" {
		t.Fatalf("unexpected nested masking: %+v", nested)
	}
}
