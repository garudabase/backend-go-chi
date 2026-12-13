package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/garudabase/backend-go-chi/internal/config"
	"github.com/garudabase/backend-go-chi/internal/core/crypto"
	"github.com/garudabase/backend-go-chi/internal/core/storage"
	"github.com/garudabase/backend-go-chi/internal/health"
	"github.com/garudabase/backend-go-chi/internal/module/access"
	"github.com/garudabase/backend-go-chi/internal/module/audit"
	"github.com/garudabase/backend-go-chi/internal/module/auth"
	"github.com/garudabase/backend-go-chi/internal/module/session"
	"github.com/garudabase/backend-go-chi/internal/server"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("postgres connect error: %v", err)
	}
	defer db.Close()

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		log.Fatalf("redis url error: %v", err)
	}
	redisClient := redis.NewClient(redisOpts)
	defer redisClient.Close()

	autoGenKeys := cfg.AppEnv != "prod" && cfg.AppEnv != "production"
	jwtMgr, err := crypto.NewJWTManager(cfg.JWTPrivateKeyPath, cfg.JWTPublicKeyPath, cfg.JWTIssuer, cfg.JWTAudience, cfg.JWTAccessTTLSeconds, autoGenKeys)
	if err != nil {
		log.Fatalf("jwt key error: %v", err)
	}

	secretBox, err := crypto.NewSecretBox(cfg.MFAEncryptionKeyHex)
	if err != nil {
		log.Fatalf("mfa secretbox error: %v", err)
	}

	store, err := storage.NewLocalStore(cfg.StorageLocalDir)
	if err != nil {
		log.Fatalf("storage init error: %v", err)
	}

	auditLogger := audit.NewLogger(db, cfg.AppName, cfg.AppEnv)
	accessSvc := access.NewService(db, redisClient)
	sessionSvc := session.NewService(db, redisClient, cfg.JWTRefreshTTLSeconds)
	authHandler := auth.NewHandler(cfg, db, redisClient, jwtMgr, secretBox, sessionSvc, accessSvc, auditLogger, store)
	healthHandler := health.NewHandler(db, redisClient)

	router := server.NewRouter(server.Dependencies{
		Config:  cfg,
		Redis:   redisClient,
		JWT:     jwtMgr,
		Health:  healthHandler,
		Auth:    authHandler,
		Access:  accessSvc,
		Session: sessionSvc,
		Audit:   auditLogger,
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("GarudaBase Go+Chi API listening on http://%s (env=%s)", cfg.HTTPAddr, cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
