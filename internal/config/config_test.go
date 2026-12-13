package config_test

import (
	"testing"

	"github.com/garudabase/backend-go-chi/internal/config"
)

func TestValidateProdSecrets(t *testing.T) {
	cfg := config.Config{
		AppEnv:              "prod",
		MFAEncryptionKeyHex: "0000000000000000000000000000000000000000000000000000000000000000",
		CORSAllowOrigins:    []string{"https://app.garudabase.dev"},
	}
	if err := cfg.ValidateProdSecrets(); err == nil {
		t.Fatal("expected all-zero MFA key to fail in prod")
	}

	cfg.MFAEncryptionKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.CORSAllowOrigins = []string{"*"}
	if err := cfg.ValidateProdSecrets(); err == nil {
		t.Fatal("expected wildcard CORS to fail in prod")
	}

	cfg.CORSAllowOrigins = []string{"https://app.garudabase.dev"}
	if err := cfg.ValidateProdSecrets(); err != nil {
		t.Fatalf("expected valid prod config, got %v", err)
	}
}
