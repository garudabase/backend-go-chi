package config

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	AppEnv              string
	AppName             string
	HTTPAddr            string
	DatabaseURL         string
	RedisURL            string
	JWTPrivateKeyPath   string
	JWTPublicKeyPath    string
	JWTIssuer           string
	JWTAudience         string
	JWTAccessTTLSeconds int
	JWTRefreshTTLSeconds int
	MFAEncryptionKeyHex string
	CORSAllowOrigins    []string
	TrustedProxies      []string
	StorageDriver       string
	StorageLocalDir     string
	SMTPHost            string
	SMTPPort            int
	MailFrom            string
}

func Load() (Config, error) {
	loadDotEnv(".env")
	loadDotEnv(".env.local")

	cfg := Config{
		AppEnv:               getEnv("APP_ENV", "dev"),
		AppName:              getEnv("APP_NAME", "garudabase-go-chi"),
		HTTPAddr:             getEnv("HTTP_ADDR", "127.0.0.1:8001"),
		DatabaseURL:          getEnv("DATABASE_URL", "postgres://garudabase:garudabase@127.0.0.1:5432/garudabase?sslmode=disable"),
		RedisURL:             getEnv("REDIS_URL", "redis://127.0.0.1:6379/1"),
		JWTPrivateKeyPath:    getEnv("JWT_PRIVATE_KEY_PATH", "config/jwt/private.pem"),
		JWTPublicKeyPath:     getEnv("JWT_PUBLIC_KEY_PATH", "config/jwt/public.pem"),
		JWTIssuer:            getEnv("JWT_ISSUER", "garudabase"),
		JWTAudience:          getEnv("JWT_AUDIENCE", "garudabase-api"),
		JWTAccessTTLSeconds:  getEnvInt("JWT_ACCESS_TTL_SECONDS", 900),
		JWTRefreshTTLSeconds: getEnvInt("JWT_REFRESH_TTL_SECONDS", 1209600),
		MFAEncryptionKeyHex:  getEnv("MFA_ENCRYPTION_KEY", "0000000000000000000000000000000000000000000000000000000000000000"),
		CORSAllowOrigins:     splitCSV(getEnv("CORS_ALLOW_ORIGINS", "http://127.0.0.1:4321,http://localhost:4321")),
		TrustedProxies:       splitCSV(getEnv("TRUSTED_PROXIES", "127.0.0.1")),
		StorageDriver:        getEnv("STORAGE_DRIVER", "local"),
		StorageLocalDir:      getEnv("STORAGE_LOCAL_DIR", "var/storage"),
		SMTPHost:             getEnv("SMTP_HOST", "127.0.0.1"),
		SMTPPort:             getEnvInt("SMTP_PORT", 1025),
		MailFrom:             getEnv("MAIL_FROM", "noreply@garudabase.dev"),
	}

	if err := cfg.ValidateProdSecrets(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c Config) ValidateProdSecrets() error {
	if c.AppEnv != "prod" && c.AppEnv != "production" {
		return nil
	}
	if len(c.MFAEncryptionKeyHex) != 64 || strings.Trim(c.MFAEncryptionKeyHex, "0") == "" {
		return errors.New("MFA_ENCRYPTION_KEY must be a non-zero 64-char hex key in production")
	}
	for _, origin := range c.CORSAllowOrigins {
		if origin == "*" {
			return errors.New("CORS_ALLOW_ORIGINS must not contain wildcard '*' in production")
		}
	}
	return nil
}

func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.Trim(strings.TrimSpace(line[idx+1:]), `"'`)
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			return parsed
		}
	}
	return fallback
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
