package store

// Compile-time guarantee that the SQLite store can back the lab chi router
// through the api.Store interface. If the lab API gains a route, this breaks
// the build here instead of failing at request time in the desktop app.
import "aegis/internal/api"

var _ api.Store = (*DB)(nil)
