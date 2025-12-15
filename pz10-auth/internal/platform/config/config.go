package config

import (
	"log"
	"os"
	"time"
)

type Config struct {
	Port         string
	JWTSecret    []byte
	AccessTTL    time.Duration
	RefreshTTL   time.Duration
	RateLimit    int
	RateWindow   time.Duration
}

func Load() Config {
	port := os.Getenv("APP_PORT")
	if port == "" {
		port = "8080"
	}

	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		log.Fatal("JWT_SECRET is required")
	}
	
	accessTTL := os.Getenv("ACCESS_TTL")
	if accessTTL == "" {
		accessTTL = "15m"
	}
	accessDur, err := time.ParseDuration(accessTTL)
	if err != nil {
		log.Fatal("bad ACCESS_TTL")
	}
	
	refreshTTL := os.Getenv("REFRESH_TTL")
	if refreshTTL == "" {
		refreshTTL = "168h" // 7 дней
	}
	refreshDur, err := time.ParseDuration(refreshTTL)
	if err != nil {
		log.Fatal("bad REFRESH_TTL")
	}
	
	rateLimit := 5
	rateWindow := 5 * time.Minute

	return Config{
		Port:       ":" + port,
		JWTSecret:  []byte(secret),
		AccessTTL:  accessDur,
		RefreshTTL: refreshDur,
		RateLimit:  rateLimit,
		RateWindow: rateWindow,
	}
}