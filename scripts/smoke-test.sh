#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8001}"
TEST_EMAIL="${TEST_EMAIL:-smoke-$(date +%s)-$$@garudabase.dev}"
TEST_PASS="${TEST_PASS:-SmokePass123!}"
NEW_PASS="${NEW_PASS:-SmokePass456!}"

for cmd in curl jq base64; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command '$cmd' is not installed." >&2
    exit 1
  fi
done

PASS_COUNT=0
FAIL_COUNT=0
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '  [PASS] %s\n' "$1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '  [FAIL] %s\n' "$1" >&2
  exit 1
}

assert_status() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  local body_file="${4:-}"
  if [[ "$actual" == "$expected" ]]; then
    pass "$label (HTTP $actual)"
  else
    printf '  [FAIL] %s — expected HTTP %s, got HTTP %s\n' "$label" "$expected" "$actual" >&2
    if [[ -n "$body_file" && -s "$body_file" ]]; then
      cat "$body_file" >&2
      echo >&2
    fi
    exit 1
  fi
}

echo "=== GarudaBase API Smoke Test ($BASE_URL) ==="

# 1. Health & OpenAPI
BODY="$TMP_DIR/health_live.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE_URL/health/live")
assert_status "200" "$STATUS" "GET /health/live" "$BODY"

BODY="$TMP_DIR/health_ready.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE_URL/health/ready")
assert_status "200" "$STATUS" "GET /health/ready" "$BODY"

BODY="$TMP_DIR/openapi.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE_URL/api/doc.json")
assert_status "200" "$STATUS" "GET /api/doc.json" "$BODY"
jq -e '.openapi and .paths["/api/v1/auth/login"]' "$BODY" >/dev/null || fail "OpenAPI spec missing expected paths"
pass "OpenAPI JSON valid"

# 2. Unauthenticated 401 & i18n Problem Details
BODY="$TMP_DIR/unauth_en.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Accept-Language: en" "$BASE_URL/api/v1/auth/me")
assert_status "401" "$STATUS" "GET /api/v1/auth/me unauthenticated (en)" "$BODY"
jq -e '.error_code == "auth.token_required"' "$BODY" >/dev/null || fail "Expected auth.token_required in en response"
pass "Problem Details error_code=auth.token_required (en)"

BODY="$TMP_DIR/unauth_id.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Accept-Language: id" "$BASE_URL/api/v1/auth/me")
assert_status "401" "$STATUS" "GET /api/v1/auth/me unauthenticated (id)" "$BODY"
jq -e '.detail == "Token autentikasi diperlukan."' "$BODY" >/dev/null || fail "Expected localized Indonesian detail"
pass "Localized Problem Details (id)"

# 3. Register
BODY="$TMP_DIR/register.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/register" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$TEST_EMAIL\",\"password\":\"$TEST_PASS\",\"fullName\":\"Smoke Tester\"}")
assert_status "201" "$STATUS" "POST /api/v1/auth/register" "$BODY"

# 4. Login (wrong password -> 401, valid password -> 200)
BODY="$TMP_DIR/login_bad.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$TEST_EMAIL\",\"password\":\"WrongPass999!\"}")
assert_status "401" "$STATUS" "POST /api/v1/auth/login (invalid password)" "$BODY"

BODY="$TMP_DIR/login.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$TEST_EMAIL\",\"password\":\"$TEST_PASS\"}")
assert_status "200" "$STATUS" "POST /api/v1/auth/login (valid)" "$BODY"

ACCESS_TOKEN=$(jq -r '.access_token' "$BODY")
REFRESH_TOKEN=$(jq -r '.refresh_token' "$BODY")
[[ -n "$ACCESS_TOKEN" && "$ACCESS_TOKEN" != "null" ]] || fail "Missing access_token"
[[ -n "$REFRESH_TOKEN" && "$REFRESH_TOKEN" != "null" ]] || fail "Missing refresh_token"
pass "Extracted JWT access_token & refresh_token"

# 5. Profile /me (GET & PATCH)
BODY="$TMP_DIR/me.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $ACCESS_TOKEN" "$BASE_URL/api/v1/auth/me")
assert_status "200" "$STATUS" "GET /api/v1/auth/me" "$BODY"
jq -e --arg email "$TEST_EMAIL" '.email == $email' "$BODY" >/dev/null || fail "/me email mismatch"
pass "/me returns registered user"

BODY="$TMP_DIR/me_patch.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X PATCH "$BASE_URL/api/v1/auth/me" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"fullName":"Smoke Updated"}')
assert_status "200" "$STATUS" "PATCH /api/v1/auth/me" "$BODY"
jq -e '.full_name == "Smoke Updated"' "$BODY" >/dev/null || fail "Profile full_name not updated"
pass "Profile full_name updated"

# 6. Avatar upload (reject .php, accept valid PNG, download)
echo '<?php echo "bad"; ?>' > "$TMP_DIR/bad.php"
BODY="$TMP_DIR/avatar_bad.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/me/avatar" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -F "file=@$TMP_DIR/bad.php;type=application/x-php")
assert_status "400" "$STATUS" "POST /api/v1/auth/me/avatar (reject .php)" "$BODY"

echo "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=" | base64 -d > "$TMP_DIR/avatar.png"
BODY="$TMP_DIR/avatar_ok.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/me/avatar" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -F "file=@$TMP_DIR/avatar.png;type=image/png")
assert_status "200" "$STATUS" "POST /api/v1/auth/me/avatar (valid PNG)" "$BODY"

BODY="$TMP_DIR/avatar_dl.png"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $ACCESS_TOKEN" "$BASE_URL/api/v1/auth/me/avatar")
assert_status "200" "$STATUS" "GET /api/v1/auth/me/avatar"

# 7. RBAC Denial for regular user (403)
for admin_path in /api/v1/roles /api/v1/admin/users /api/v1/audit-logs; do
  BODY="$TMP_DIR/rbac_deny.json"
  STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $ACCESS_TOKEN" "$BASE_URL$admin_path")
  assert_status "403" "$STATUS" "GET $admin_path (regular user denied)" "$BODY"
done

# 8. Sessions & MFA Setup
BODY="$TMP_DIR/sessions.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $ACCESS_TOKEN" "$BASE_URL/api/v1/sessions")
assert_status "200" "$STATUS" "GET /api/v1/sessions" "$BODY"

BODY="$TMP_DIR/mfa_setup.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/mfa/setup" \
  -H "Authorization: Bearer $ACCESS_TOKEN")
assert_status "200" "$STATUS" "POST /api/v1/auth/mfa/setup" "$BODY"
jq -e '.secret and .provisioning_uri' "$BODY" >/dev/null || fail "MFA setup missing secret or provisioning_uri"
pass "MFA setup returned secret & provisioning_uri"

# 9. Logout current session, then verify it is rejected
BODY="$TMP_DIR/logout.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/logout" \
  -H "Authorization: Bearer $ACCESS_TOKEN")
assert_status "204" "$STATUS" "POST /api/v1/auth/logout" "$BODY"

BODY="$TMP_DIR/logout_me.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $ACCESS_TOKEN" "$BASE_URL/api/v1/auth/me")
assert_status "401" "$STATUS" "GET /api/v1/auth/me (logged-out session rejected)" "$BODY"

# 10. Change Password & Re-login? No — login with current password? Wait: change-password needs auth!
# Login again, change password, then test refresh rotation & reuse detection
BODY="$TMP_DIR/login_new.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$TEST_EMAIL\",\"password\":\"$TEST_PASS\"}")
assert_status "200" "$STATUS" "POST /api/v1/auth/login (re-login)" "$BODY"
ACCESS_TOKEN=$(jq -r '.access_token' "$BODY")
REFRESH_TOKEN=$(jq -r '.refresh_token' "$BODY")

BODY="$TMP_DIR/change_pw.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/change-password" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"currentPassword\":\"$TEST_PASS\",\"newPassword\":\"$NEW_PASS\"}")
assert_status "204" "$STATUS" "POST /api/v1/auth/change-password" "$BODY"

# 11. Refresh Token Rotation & Reuse Detection
BODY="$TMP_DIR/refresh.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/refresh" \
  -H "Content-Type: application/json" \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}")
assert_status "200" "$STATUS" "POST /api/v1/auth/refresh (rotation)" "$BODY"
NEW_ACCESS_TOKEN=$(jq -r '.access_token' "$BODY")

BODY="$TMP_DIR/refresh_reuse.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/refresh" \
  -H "Content-Type: application/json" \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}")
assert_status "401" "$STATUS" "POST /api/v1/auth/refresh (reuse detection)" "$BODY"

BODY="$TMP_DIR/revoked_me.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $NEW_ACCESS_TOKEN" "$BASE_URL/api/v1/auth/me")
assert_status "401" "$STATUS" "GET /api/v1/auth/me (revoked session rejected)" "$BODY"

# 12. Password Reset Request (202 anti-enumeration)
BODY="$TMP_DIR/pw_reset.json"
STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/password-reset/request" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$TEST_EMAIL\"}")
assert_status "202" "$STATUS" "POST /api/v1/auth/password-reset/request" "$BODY"

# 13. Optional Admin Flow (set ADMIN_EMAIL and ADMIN_PASSWORD to test)
if [[ -n "${ADMIN_EMAIL:-}" && -n "${ADMIN_PASSWORD:-}" ]]; then
  BODY="$TMP_DIR/admin_login.json"
  STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -X POST "$BASE_URL/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}")
  assert_status "200" "$STATUS" "POST /api/v1/auth/login (admin)" "$BODY"
  ADMIN_TOKEN=$(jq -r '.access_token' "$BODY")

  for admin_path in /api/v1/admin/users /api/v1/roles /api/v1/audit-logs; do
    BODY="$TMP_DIR/admin_get.json"
    STATUS=$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE_URL$admin_path")
    assert_status "200" "$STATUS" "GET $admin_path (admin)" "$BODY"
  done
fi

echo "=== All $PASS_COUNT smoke checks passed! ==="
