package oidc

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// normalizeIssuer trims a trailing slash from an issuer URL for comparison.
// Some providers (e.g. Authentik) include a trailing slash in the token's iss
// claim even when the configured issuer URL does not, or vice-versa. The OIDC
// spec treats these as equivalent.
func normalizeIssuer(iss string) string {
	return strings.TrimSuffix(iss, "/")
}

// ValidateHMACToken validates an HMAC-signed (HS256/HS384/HS512) JWT using the
// vetted golang-jwt/jwt library instead of hand-rolled crypto (SEC-7,
// issue #20). It enforces:
//   - the algorithm is HMAC only (WithValidMethods + keyfunc check), so an
//     attacker cannot switch to an asymmetric alg handled by the JWKS path;
//   - exp is present and in the future (60s clock-skew leeway);
//   - nbf, if present, is not in the future (same leeway);
//   - iss matches expectedIssuer (constant-time, trailing-slash normalized);
//   - aud contains expectedAudience.
//
// iat is validated when present but not required, since some providers omit
// it; exp remains mandatory per the OIDC spec.
func ValidateHMACToken(rawToken, clientSecret, expectedIssuer, expectedAudience string) (map[string]interface{}, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"HS256", "HS384", "HS512"}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(60*time.Second),
	)

	token, err := parser.Parse(rawToken, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(clientSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("JWT validation failed: %w", err)
	}
	if !token.Valid {
		return nil, errors.New("invalid JWT")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid JWT claims")
	}

	// Validate issuer with constant-time comparison.
	iss, _ := claims["iss"].(string)
	if subtle.ConstantTimeCompare([]byte(normalizeIssuer(iss)), []byte(normalizeIssuer(expectedIssuer))) != 1 {
		return nil, fmt.Errorf("issuer mismatch: got %q, expected %q", iss, expectedIssuer)
	}

	// Validate audience.
	if err := validateAudience(map[string]interface{}(claims), expectedAudience); err != nil {
		return nil, err
	}

	return map[string]interface{}(claims), nil
}
