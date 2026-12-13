package storage

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const MaxAvatarBytes = 2 * 1024 * 1024 // 2MB

var ErrInvalidFile = errors.New("invalid avatar file")

type Store interface {
	Put(key string, data []byte) error
	Get(key string) ([]byte, string, error)
	Delete(key string) error
}

type LocalStore struct {
	baseDir string
}

func NewLocalStore(baseDir string) (*LocalStore, error) {
	if err := os.MkdirAll(baseDir, 0o750); err != nil {
		return nil, err
	}
	return &LocalStore{baseDir: baseDir}, nil
}

func ValidateImage(data []byte) (string, string, error) {
	if len(data) == 0 || len(data) > MaxAvatarBytes {
		return "", "", ErrInvalidFile
	}
	mimeType := http.DetectContentType(data)
	switch mimeType {
	case "image/png":
		return mimeType, ".png", nil
	case "image/jpeg":
		return mimeType, ".jpg", nil
	case "image/webp":
		return mimeType, ".webp", nil
	default:
		return "", "", ErrInvalidFile
	}
}

func (s *LocalStore) safePath(key string) (string, error) {
	cleaned := filepath.Clean(strings.TrimLeft(key, "/"))
	if cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", errors.New("invalid storage key")
	}
	full := filepath.Join(s.baseDir, cleaned)
	absBase, _ := filepath.Abs(s.baseDir)
	absFull, _ := filepath.Abs(full)
	if !strings.HasPrefix(absFull, absBase+string(filepath.Separator)) {
		return "", errors.New("path traversal blocked")
	}
	return full, nil
}

func (s *LocalStore) Put(key string, data []byte) error {
	path, err := s.safePath(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func (s *LocalStore) Get(key string) ([]byte, string, error) {
	path, err := s.safePath(key)
	if err != nil {
		return nil, "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	mimeType := http.DetectContentType(data)
	return data, mimeType, nil
}

func (s *LocalStore) Delete(key string) error {
	path, err := s.safePath(key)
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
