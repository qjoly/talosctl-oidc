package oidc

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func signHS256(t *testing.T, secret string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}
	return signed
}

func TestValidateHMACToken_LibrarySigned(t *testing.T) {
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"exp": now + 3600,
		"iat": now,
		"sub": "user-123",
	})
	claims, err := ValidateIDToken(token, nil, "https://issuer.example.com", "client-id", "test-secret", []string{"HS256"})
	if err != nil {
		t.Fatalf("expected valid token, got %v", err)
	}
	if sub, _ := claims["sub"].(string); sub != "user-123" {
		t.Errorf("expected sub %q, got %q", "user-123", sub)
	}
}

func TestValidateHMACToken_WrongSecret(t *testing.T) {
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"exp": now + 3600,
	})
	_, err := ValidateIDToken(token, nil, "https://issuer.example.com", "client-id", "wrong-secret", []string{"HS256"})
	if err == nil {
		t.Error("expected error for wrong secret")
	}
}

func TestValidateHMACToken_Expired(t *testing.T) {
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"exp": now - 3600, // expired
	})
	_, err := ValidateIDToken(token, nil, "https://issuer.example.com", "client-id", "test-secret", []string{"HS256"})
	if err == nil {
		t.Error("expected error for expired token")
	}
}

func TestValidateHMACToken_MissingExp(t *testing.T) {
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"iat": now,
	})
	_, err := ValidateIDToken(token, nil, "https://issuer.example.com", "client-id", "test-secret", []string{"HS256"})
	if err == nil {
		t.Error("expected error for missing exp claim")
	}
}

func TestValidateHMACToken_AlgConfusion(t *testing.T) {
	// A token claiming alg=RS256 but signed with HMAC must be rejected by the
	// keyfunc: it is not a SigningMethodHMAC.
	now := time.Now().Unix()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"exp": now + 3600,
	})
	// Re-sign manually with the header alg rewritten to RS256.
	signed, err := token.SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	forged := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" + "." + signed[len("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."):]
	_, err = ValidateIDToken(forged, &JWKS{}, "https://issuer.example.com", "client-id", "test-secret", []string{"RS256", "HS256"})
	if err == nil {
		t.Error("expected error for alg-confusion token (RS256 header, HMAC signature)")
	}
}

func TestValidateIDToken_NilJWKSPanicsNoMore(t *testing.T) {
	// An asymmetric alg with no JWKS must return an error, not panic.
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"exp": now + 3600,
	})
	signed := token
	forged := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" + "." + signed[len("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."):]
	if _, err := ValidateIDToken(forged, nil, "https://issuer.example.com", "client-id", "test-secret", []string{"RS256"}); err == nil {
		t.Error("expected error for nil JWKS with asymmetric alg")
	}
}

func TestValidateHMACToken_IssuerTrailingSlash(t *testing.T) {
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com/",
		"aud": "client-id",
		"exp": now + 3600,
	})
	_, err := ValidateIDToken(token, nil, "https://issuer.example.com", "client-id", "test-secret", []string{"HS256"})
	if err != nil {
		t.Errorf("expected trailing-slash issuer to be normalized, got %v", err)
	}
}

func TestValidateHMACToken_AudienceMismatch(t *testing.T) {
	now := time.Now().Unix()
	token := signHS256(t, "test-secret", jwt.MapClaims{
		"iss": "https://issuer.example.com",
		"aud": "other-client",
		"exp": now + 3600,
	})
	_, err := ValidateIDToken(token, nil, "https://issuer.example.com", "client-id", "test-secret", []string{"HS256"})
	if err == nil {
		t.Error("expected error for audience mismatch")
	}
}
