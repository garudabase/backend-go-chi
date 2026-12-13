package storage_test

import (
	"encoding/base64"
	"testing"

	"github.com/garudabase/backend-go-chi/internal/core/storage"
)

func TestValidateImageAndLocalStore(t *testing.T) {
	if _, _, err := storage.ValidateImage([]byte("<?php echo 'hack'; ?>")); err == nil {
		t.Fatal("expected PHP script upload to be rejected")
	}

	pngBytes, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	mimeType, ext, err := storage.ValidateImage(pngBytes)
	if err != nil || mimeType != "image/png" || ext != ".png" {
		t.Fatalf("expected valid PNG, got mime=%s ext=%s err=%v", mimeType, ext, err)
	}

	store, err := storage.NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore failed: %v", err)
	}
	if err := store.Put("../escape.png", pngBytes); err == nil {
		t.Fatal("expected path traversal to be blocked")
	}
	if err := store.Put("avatars/u1/avatar.png", pngBytes); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	got, gotMime, err := store.Get("avatars/u1/avatar.png")
	if err != nil || len(got) != len(pngBytes) || gotMime != "image/png" {
		t.Fatalf("Get mismatch: len=%d mime=%s err=%v", len(got), gotMime, err)
	}
}
