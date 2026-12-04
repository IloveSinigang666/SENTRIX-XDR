package store

// Isolation state and the quarantine vault ledger (local-only operational
// tables; the vault blobs themselves live under %ProgramData%\AegisEDR\vault
// and are written by the elevated helper).

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

/* ---------------- process exclusions ---------------- */

// Exclusion is one allowlist entry (full DTO for the settings UI). The
// behavioral detectors match processes against these and skip excluded ones.
type Exclusion struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // image | path | hash
	Value     string `json:"value"`
	Note      string `json:"note,omitempty"`
	CreatedAt string `json:"createdAt"`
}

func (s *DB) ListExclusions(ctx context.Context) ([]Exclusion, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, kind, value, note, created_at
		FROM exclusions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exclusion{}
	for rows.Next() {
		var e Exclusion
		if err := rows.Scan(&e.ID, &e.Kind, &e.Value, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *DB) CreateExclusion(ctx context.Context, kind, value, note string) (Exclusion, error) {
	id := uuid.NewString()
	createdAt := Now()
	_, err := s.sql.ExecContext(ctx, `INSERT INTO exclusions (id, kind, value, note, created_at)
		VALUES (?, ?, ?, ?, ?)`, id, kind, value, note, createdAt)
	if err != nil {
		return Exclusion{}, err
	}
	return Exclusion{ID: id, Kind: kind, Value: value, Note: note, CreatedAt: createdAt}, nil
}

func (s *DB) DeleteExclusion(ctx context.Context, id string) error {
	ct, err := s.sql.ExecContext(ctx, `DELETE FROM exclusions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUserPasswordHash updates one user's bcrypt password hash (used for the
// machine's API credential - SOAR logs in with it).
func (s *DB) SetUserPasswordHash(ctx context.Context, userID, passwordHash string) error {
	ct, err := s.sql.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`,
		passwordHash, userID)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

/* ---------------- settings (local key/value) ---------------- */

// GetSetting returns a setting value ("" when unset) - used for dashboard
// TI keys and future local preferences.
func (s *DB) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.sql.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting upserts one setting.
func (s *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.sql.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// DeleteSetting removes one setting.
func (s *DB) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.sql.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

/* ---------------- isolation ---------------- */

// Isolation is the singleton row describing active containment.
type Isolation struct {
	Active    bool
	Since     *string
	ExpiresAt *string
	RuleTag   string
}

func (s *DB) Isolation(ctx context.Context) (Isolation, error) {
	var out Isolation
	var active int
	err := s.sql.QueryRowContext(ctx,
		`SELECT active, since, expires_at, rule_tag FROM isolation WHERE id = 1`).
		Scan(&active, &out.Since, &out.ExpiresAt, &out.RuleTag)
	if errors.Is(err, sql.ErrNoRows) {
		return Isolation{}, nil
	}
	if err != nil {
		return Isolation{}, err
	}
	out.Active = active == 1
	return out, nil
}

// SetIsolation writes the containment window. expires empty clears the row.
func (s *DB) SetIsolation(ctx context.Context, active bool, since, expires string) error {
	if !active {
		_, err := s.sql.ExecContext(ctx,
			`UPDATE isolation SET active = 0, since = NULL, expires_at = NULL WHERE id = 1`)
		return err
	}
	_, err := s.sql.ExecContext(ctx,
		`UPDATE isolation SET active = 1, since = ?, expires_at = ? WHERE id = 1`, since, expires)
	return err
}

// IsolationExpired reports whether an active containment window has lapsed.
func (s *DB) IsolationExpired(ctx context.Context) (bool, error) {
	iso, err := s.Isolation(ctx)
	if err != nil || !iso.Active {
		return false, err
	}
	if iso.ExpiresAt == nil || *iso.ExpiresAt == "" {
		return false, nil
	}
	exp, err := ParseTime(*iso.ExpiresAt)
	if err != nil {
		return false, nil
	}
	return time.Now().UTC().After(exp), nil
}

/* ---------------- quarantine vault ---------------- */

// QuarantineItem is one entry in the vault ledger.
type QuarantineItem struct {
	ID          string  `json:"id"`
	OriginalPath string `json:"originalPath"`
	SHA256      string  `json:"sha256"`
	Size        int64   `json:"size"`
	VaultPath   string  `json:"vaultPath"`
	CreatedAt   string  `json:"createdAt"`
	CreatedBy   string  `json:"createdBy"`
	RestoredAt  *string `json:"restoredAt,omitempty"`
}

// InsertQuarantine records a vaulted file (the helper returns the metadata).
func (s *DB) InsertQuarantine(ctx context.Context, q QuarantineItem) error {
	_, err := s.sql.ExecContext(ctx, `INSERT INTO quarantine
		(id, original_path, sha256, size, vault_path, created_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		q.ID, q.OriginalPath, q.SHA256, q.Size, q.VaultPath, q.CreatedAt, q.CreatedBy)
	return err
}

func (s *DB) ListQuarantine(ctx context.Context) ([]QuarantineItem, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, original_path, sha256, size, vault_path, created_at, created_by, restored_at
		FROM quarantine ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []QuarantineItem{}
	for rows.Next() {
		var q QuarantineItem
		if err := rows.Scan(&q.ID, &q.OriginalPath, &q.SHA256, &q.Size, &q.VaultPath, &q.CreatedAt, &q.CreatedBy, &q.RestoredAt); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (s *DB) QuarantineByID(ctx context.Context, id string) (QuarantineItem, error) {
	var q QuarantineItem
	err := s.sql.QueryRowContext(ctx, `SELECT id, original_path, sha256, size, vault_path, created_at, created_by, restored_at
		FROM quarantine WHERE id = ?`, id).
		Scan(&q.ID, &q.OriginalPath, &q.SHA256, &q.Size, &q.VaultPath, &q.CreatedAt, &q.CreatedBy, &q.RestoredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return q, ErrNotFound
	}
	return q, err
}

// MarkQuarantineRestored stamps the restore time and clears the vault path.
func (s *DB) MarkQuarantineRestored(ctx context.Context, id string) error {
	_, err := s.sql.ExecContext(ctx,
		`UPDATE quarantine SET restored_at = ?, vault_path = '' WHERE id = ?`, Now(), id)
	return err
}

// DeleteQuarantine removes the ledger row (the vault blob is removed by the
// elevated helper before this runs).
func (s *DB) DeleteQuarantine(ctx context.Context, id string) error {
	ct, err := s.sql.ExecContext(ctx, `DELETE FROM quarantine WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
