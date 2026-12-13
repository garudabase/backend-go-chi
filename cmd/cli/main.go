package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/garudabase/backend-go-chi/internal/config"
	"github.com/garudabase/backend-go-chi/internal/core/crypto"
	"github.com/garudabase/backend-go-chi/internal/module/access"
	"github.com/garudabase/backend-go-chi/internal/module/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: cli <migrate|seed-rbac|create-admin|purge-sessions>")
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx := context.Background()
	db, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("postgres connect error: %v", err)
	}
	defer db.Close()

	switch os.Args[1] {
	case "migrate":
		sqlBytes, err := os.ReadFile("migrations/001_init.sql")
		if err != nil {
			log.Fatalf("read migration error: %v", err)
		}
		if _, err := db.Exec(ctx, string(sqlBytes)); err != nil {
			log.Fatalf("migrate error: %v", err)
		}
		fmt.Println("Migrations applied.")

	case "seed-rbac":
		svc := access.NewService(db, nil)
		if err := svc.SeedRBAC(ctx); err != nil {
			log.Fatalf("seed-rbac error: %v", err)
		}
		fmt.Println("RBAC roles and permissions seeded.")

	case "create-admin":
		if len(os.Args) < 4 {
			log.Fatal("usage: cli create-admin <email> <password>")
		}
		email := strings.ToLower(strings.TrimSpace(os.Args[2]))
		password := os.Args[3]
		if len(password) < 12 {
			log.Fatal("password must be at least 12 characters")
		}
		hash, err := crypto.HashPassword(password)
		if err != nil {
			log.Fatalf("hash error: %v", err)
		}
		var uid uuid.UUID
		err = db.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&uid)
		if err != nil {
			uid, _ = uuid.NewV7()
			if _, err := db.Exec(ctx, `INSERT INTO users (id, email, password_hash, status, mfa_enabled, failed_login_attempts, email_verified_at, created_at, updated_at) VALUES ($1, $2, $3, 'active', FALSE, 0, NOW(), NOW(), NOW())`, uid, email, hash); err != nil {
				log.Fatalf("insert admin error: %v", err)
			}
		}
		var roleID uuid.UUID
		if err := db.QueryRow(ctx, `SELECT id FROM roles WHERE name = 'ROLE_SUPER_ADMIN'`).Scan(&roleID); err != nil {
			log.Fatal("ROLE_SUPER_ADMIN not found; run seed-rbac first")
		}
		_, _ = db.Exec(ctx, `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, uid, roleID)
		fmt.Printf("Super Admin ready: %s\n", email)

	case "purge-sessions":
		days := 30
		for _, arg := range os.Args[2:] {
			if strings.HasPrefix(arg, "--days=") {
				if parsed, err := strconv.Atoi(strings.TrimPrefix(arg, "--days=")); err == nil && parsed > 0 {
					days = parsed
				}
			}
		}
		svc := session.NewService(db, nil, cfg.JWTRefreshTTLSeconds)
		count, err := svc.PurgeOld(ctx, days)
		if err != nil {
			log.Fatalf("purge error: %v", err)
		}
		fmt.Printf("Purged %d expired/revoked sessions.\n", count)

	default:
		log.Fatalf("unknown command: %s", os.Args[1])
	}
}
