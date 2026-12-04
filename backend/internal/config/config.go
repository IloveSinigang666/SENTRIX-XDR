// Package config reads server configuration from the environment with
// lab-friendly defaults. Production deployments must override the secrets.
package config

import (
	"os"
	"strconv"
)

type Config struct {
	Port        string // HTTP listen port
	DatabaseURL string // Postgres connection string
	JWTSecret   string // HMAC secret for user sessions
	IngestToken string // service token for the synthetic event generator
	APIToken    string // settings-managed API token for machine integrations (SOAR); empty = disabled
	FrontendURL string // allowed CORS origin
}

func Load() Config {
	return Config{
		Port:        env("AEGIS_PORT", "8081"),
		DatabaseURL: env("AEGIS_DATABASE_URL", "postgres://edr:edr@localhost:5432/edr"),
		JWTSecret:   env("AEGIS_JWT_SECRET", "dev-only-insecure-secret-change-me"),
		IngestToken: env("AEGIS_INGEST_TOKEN", "dev-only-ingest-token"),
		APIToken:    os.Getenv("AEGIS_API_TOKEN"), // opt-in: machine integrations present a bare bearer
		FrontendURL: env("AEGIS_FRONTEND_URL", "http://localhost:5173"),
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func EnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
