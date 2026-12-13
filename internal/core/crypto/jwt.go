package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWTClaims struct {
	SessionID string `json:"sid"`
	Email     string `json:"email"`
	jwt.RegisteredClaims
}

type JWTManager struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	issuer     string
	audience   string
	accessTTL  time.Duration
}

func NewJWTManager(privatePath, publicPath, issuer, audience string, accessTTLSeconds int, autoGenerate bool) (*JWTManager, error) {
	privBytes, err := os.ReadFile(privatePath)
	if err != nil && errors.Is(err, os.ErrNotExist) && autoGenerate {
		if genErr := generateRSAKeypair(privatePath, publicPath); genErr != nil {
			return nil, genErr
		}
		privBytes, err = os.ReadFile(privatePath)
	}
	if err != nil {
		return nil, err
	}
	pubBytes, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, err
	}

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privBytes)
	if err != nil {
		return nil, err
	}
	pubKey, err := jwt.ParseRSAPublicKeyFromPEM(pubBytes)
	if err != nil {
		return nil, err
	}

	return &JWTManager{
		privateKey: privKey,
		publicKey:  pubKey,
		issuer:     issuer,
		audience:   audience,
		accessTTL:  time.Duration(accessTTLSeconds) * time.Second,
	}, nil
}

func (m *JWTManager) SignAccessToken(userID, email, sessionID string) (string, error) {
	now := time.Now().UTC()
	claims := JWTClaims{
		SessionID: sessionID,
		Email:     email,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			Issuer:    m.issuer,
			Audience:  jwt.ClaimStrings{m.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.accessTTL)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(m.privateKey)
}

func (m *JWTManager) VerifyAccessToken(tokenStr string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(
		tokenStr,
		&JWTClaims{},
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, errors.New("unexpected signing method")
			}
			return m.publicKey, nil
		},
		jwt.WithIssuer(m.issuer),
		jwt.WithAudience(m.audience),
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
	)
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid || claims.Subject == "" || claims.SessionID == "" {
		return nil, errors.New("invalid claims")
	}
	return claims, nil
}

func generateRSAKeypair(privatePath, publicPath string) error {
	if err := os.MkdirAll(filepath.Dir(privatePath), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(publicPath), 0o750); err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	pubASN1, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubASN1,
	})
	if err := os.WriteFile(privatePath, privPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(publicPath, pubPEM, 0o644)
}
