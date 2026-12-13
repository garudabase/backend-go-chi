package access_test

import (
	"testing"

	"github.com/garudabase/backend-go-chi/internal/module/access"
)

func TestHasPermission(t *testing.T) {
	if !access.HasPermission([]string{"ROLE_SUPER_ADMIN"}, nil, "audit:read") {
		t.Fatal("expected ROLE_SUPER_ADMIN to have all permissions")
	}
	if !access.HasPermission([]string{"ROLE_USER"}, []string{"users:read"}, "users:read") {
		t.Fatal("expected matching permission to pass")
	}
	if access.HasPermission([]string{"ROLE_USER"}, []string{"users:read"}, "users:write") {
		t.Fatal("expected missing permission to be denied")
	}
}
