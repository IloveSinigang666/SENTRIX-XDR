package actions

import (
	"path/filepath"
	"testing"

	"aegis/service/internal/store"
)

func openEngineDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "aegis.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func HostInfoStub() store.HostInfo {
	return store.HostInfo{Hostname: "test-pc", OS: "windows"}
}

func storeNow() string { return store.Now() }
