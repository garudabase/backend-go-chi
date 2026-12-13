# GarudaBase — Backend Go (Chi + pgx + Redis)

Enterprise-grade, security-first **Go 1.24+ / Chi v5** starter template implementing GarudaBase's 5 core foundational modules and standard API contract (`garudabase/backend-go-chi`).

---

## Core Modules Implemented

1. **Auth & Admin** (`internal/module/auth`) — Argon2id password hashing, Login/Register/Logout, Email Verification, Password Reset, Profile Update (`PATCH /api/v1/auth/me`), Change Password, Secure Avatar Upload (`POST/GET /api/v1/auth/me/avatar`), MFA TOTP (`SecretBox` XChaCha20-Poly1305), Brute-force lockout, Account Anonymization (`DELETE /api/v1/auth/me`), and Admin User Management (`/api/v1/admin/users`, Reset MFA & Force Password Reset).
2. **Role & Permission** (`internal/module/access`) — Granular `resource:action` RBAC with Redis caching, `seed-rbac`, and `create-admin` CLI commands.
3. **Session** (`internal/module/session`) — PostgreSQL + Redis hybrid store, Refresh token rotation + reuse detection, active session listing & revocation, and `purge-sessions` CLI.
4. **Middleware** (`internal/module/middleware`, `internal/server/router.go`) — Strict pipeline: `CorrelationID` (`X-Request-Id`) -> `SecurityHeaders` -> `CORS` -> `RateLimit` -> `Authenticate` (`RS256` JWT + Redis revocation check) -> `RequirePermission`, with RFC 9457 `application/problem+json` + i18n (`en`/`id`).
5. **Audit Logs** (`internal/module/audit`) — Structured JSON logs (`app`, `security`, `audit`) with recursive `PiiMasker` and Postgres `audit_logs` persistence.

---

## Quick Start

```bash
cp .env.example .env
docker compose up -d

make migrate
make seed-rbac
go run ./cmd/cli create-admin admin@garudabase.dev StrongAdminPass123!

make test
make run
```

## Smoke Test (`curl`)

```bash
make smoke-test
```

See [garudabase/garudabase](https://github.com/garudabase/garudabase) for full architecture and security standards.
