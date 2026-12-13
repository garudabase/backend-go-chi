package i18n

import "strings"

type Locale string

const (
	LocaleEN Locale = "en"
	LocaleID Locale = "id"
)

func ResolveLocale(acceptLang string) Locale {
	lower := strings.ToLower(strings.TrimSpace(acceptLang))
	if strings.HasPrefix(lower, "id") {
		return LocaleID
	}
	return LocaleEN
}

var messages = map[Locale]map[string]string{
	LocaleEN: {
		"auth.token_required":       "Authentication token is required.",
		"auth.invalid_token":        "Invalid or expired authentication token.",
		"auth.session_revoked":      "Session has been revoked.",
		"auth.invalid_credentials":  "Invalid email or password.",
		"auth.account_locked":       "Account temporarily locked due to too many failed attempts.",
		"auth.account_inactive":     "Account is not active.",
		"auth.mfa_required":         "Valid MFA code is required.",
		"auth.mfa_invalid":          "Invalid MFA verification code.",
		"auth.email_exists":         "Email address is already registered.",
		"auth.invalid_password":     "Current password is incorrect.",
		"auth.invalid_reset_token":  "Invalid or expired password reset token.",
		"auth.invalid_verify_token": "Invalid or expired email verification token.",
		"auth.user_not_found":       "User not found.",
		"rbac.forbidden":            "You do not have permission to perform this action.",
		"rate_limit.exceeded":       "Too many requests. Please try again later.",
		"validation.failed":         "Request validation failed.",
		"storage.invalid_file":      "Invalid file type or size. Allowed: JPEG, PNG, WebP (max 2MB).",
		"storage.not_found":         "Avatar not found.",
		"session.not_found":         "Session not found.",
		"role.exists":               "Role already exists.",
		"internal.error":            "An internal error occurred.",
	},
	LocaleID: {
		"auth.token_required":       "Token autentikasi diperlukan.",
		"auth.invalid_token":        "Token autentikasi tidak valid atau kedaluwarsa.",
		"auth.session_revoked":      "Sesi telah dicabut.",
		"auth.invalid_credentials":  "Email atau kata sandi salah.",
		"auth.account_locked":       "Akun dikunci sementara karena terlalu banyak percobaan gagal.",
		"auth.account_inactive":     "Akun tidak aktif.",
		"auth.mfa_required":         "Kode MFA yang valid diperlukan.",
		"auth.mfa_invalid":          "Kode verifikasi MFA tidak valid.",
		"auth.email_exists":         "Alamat email sudah terdaftar.",
		"auth.invalid_password":     "Kata sandi saat ini salah.",
		"auth.invalid_reset_token":  "Token reset kata sandi tidak valid atau kedaluwarsa.",
		"auth.invalid_verify_token": "Token verifikasi email tidak valid atau kedaluwarsa.",
		"auth.user_not_found":       "Pengguna tidak ditemukan.",
		"rbac.forbidden":            "Anda tidak memiliki izin untuk melakukan tindakan ini.",
		"rate_limit.exceeded":       "Terlalu banyak permintaan. Silakan coba lagi nanti.",
		"validation.failed":         "Validasi permintaan gagal.",
		"storage.invalid_file":      "Jenis atau ukuran file tidak valid. Diizinkan: JPEG, PNG, WebP (maks 2MB).",
		"storage.not_found":         "Avatar tidak ditemukan.",
		"session.not_found":         "Sesi tidak ditemukan.",
		"role.exists":               "Peran sudah ada.",
		"internal.error":            "Terjadi kesalahan internal.",
	},
}

func Translate(locale Locale, code string) string {
	if table, ok := messages[locale]; ok {
		if msg, found := table[code]; found {
			return msg
		}
	}
	if msg, found := messages[LocaleEN][code]; found {
		return msg
	}
	return code
}
