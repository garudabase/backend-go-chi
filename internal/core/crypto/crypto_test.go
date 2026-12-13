package crypto_test

import (
	"path/filepath"
	"testing"

	"github.com/garudabase/backend-go-chi/internal/core/crypto"
)

func TestPasswordArgon2idHashAndVerify(t *testing.T) {
	hash, err := crypto.HashPassword("EnterprisePass123!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !crypto.VerifyPassword("EnterprisePass123!", hash) {
		t.Fatal("expected valid password to verify")
	}
	if crypto.VerifyPassword("WrongPass123!", hash) {
		t.Fatal("expected wrong password to fail verification")
	}
}

func TestSecretBoxEncryptDecryptAndTamper(t *testing.T) {
	box, err := crypto.NewSecretBox("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewSecretBox failed: %v", err)
	}
	enc, err := box.Encrypt("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	dec, err := box.Decrypt(enc)
	if err != nil || dec != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Decrypt mismatch: %q, err=%v", dec, err)
	}
	if _, err := box.Decrypt("dGFtcGVyZWQ="); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}
}

func TestJWTManagerSignAndVerify(t *testing.T) {
	dir := t.TempDir()
	mgr, err := crypto.NewJWTManager(
		filepath.Join(dir, "priv.pem"),
		filepath.Join(dir, "pub.pem"),
		"garudabase",
		"garudabase-api",
		900,
		true,
	)
	if err != nil {
		t.Fatalf("NewJWTManager failed: %v", err)
	}
	tok, err := mgr.SignAccessToken("user-1", "user@garudabase.dev", "sess-1")
	if err != nil {
		t.Fatalf("SignAccessToken failed: %v", err)
	}
	claims, err := mgr.VerifyAccessToken(tok)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.Subject != "user-1" || claims.SessionID != "sess-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}
