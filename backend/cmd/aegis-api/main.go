// aegis-api is the Aegis EDR control-plane API server.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"aegis/internal/api"
	"aegis/internal/config"
	"aegis/internal/detect"
	"aegis/internal/migrate"
	"aegis/internal/store"
)

func main() {
	cfg := config.Load()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	cancel()
	if err != nil {
		log.Fatalf("db connect: %v", err)
	}
	defer pool.Close()

	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	err = pool.Ping(pingCtx)
	pingCancel()
	if err != nil {
		log.Fatalf("db ping: %v (is `docker compose up -d` running in deploy/?)", err)
	}

	migCtx, migCancel := context.WithTimeout(context.Background(), 60*time.Second)
	err = migrate.Up(migCtx, pool)
	migCancel()
	if err != nil {
		log.Fatalf("migrate: %v", err)
	}

	st := store.New(pool)
	hashPw := func(pw string) (string, error) {
		b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		return string(b), err
	}
	if err := st.SeedUsers(context.Background(), hashPw); err != nil {
		log.Fatalf("seed users: %v", err)
	}

	server := api.New(cfg, st)
	// Settings-managed API token (machine integrations, e.g. SOAR): provision
	// the service account so the token maps to a real RBAC user.
	if cfg.APIToken != "" {
		if err := server.EnsureServiceUser(ctx); err != nil {
			log.Fatalf("provision service user: %v", err)
		}
		server.SetAPIToken(cfg.APIToken)
		log.Printf("API token auth enabled for %s", api.ServiceUserEmail)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           server.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	/* Phase 3: detection engine — evaluates rules + IOCs every 20s. */
	engineCtx, engineCancel := context.WithCancel(context.Background())
	defer engineCancel()
	detect.New(st).Start(engineCtx, 20*time.Second)

	go func() {
		log.Printf("aegis-api listening on :%s (db ok, migrations applied)", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Println("shutting down…")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}
