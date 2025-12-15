package jwt

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Validator interface {
	SignAccess(userID int64, email, role string) (string, error)
	SignRefresh(userID int64) (string, error)
	Parse(tokenStr string) (jwt.MapClaims, error)
	ParseWithoutValidation(tokenStr string) (jwt.MapClaims, error)
}

type HS256 struct {
	secret []byte
	accessTTL time.Duration
	refreshTTL time.Duration
}

func NewHS256(secret []byte, accessTTL, refreshTTL time.Duration) *HS256 {
	return &HS256{
		secret: secret,
		accessTTL: accessTTL,
		refreshTTL: refreshTTL,
	}
}

func (h *HS256) SignAccess(userID int64, email, role string) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"sub":   userID,
		"email": email,
		"role":  role,
		"iat":   now.Unix(),
		"exp":   now.Add(h.accessTTL).Unix(),
		"iss":   "pz10-auth",
		"aud":   "pz10-clients",
		"type":  "access",
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString(h.secret)
}

func (h *HS256) SignRefresh(userID int64) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"sub":   userID,
		"iat":   now.Unix(),
		"exp":   now.Add(h.refreshTTL).Unix(),
		"iss":   "pz10-auth",
		"aud":   "pz10-clients",
		"type":  "refresh",
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString(h.secret)
}

func (h *HS256) Parse(tokenStr string) (jwt.MapClaims, error) {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		return h.secret, nil
	},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithAudience("pz10-clients"),
		jwt.WithIssuer("pz10-auth"),
	)
	if err != nil || !t.Valid {
		return nil, err
	}
	return t.Claims.(jwt.MapClaims), nil
}

func (h *HS256) ParseWithoutValidation(tokenStr string) (jwt.MapClaims, error) {
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	return token.Claims.(jwt.MapClaims), nil
}