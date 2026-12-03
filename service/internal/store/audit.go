package store

// Append-only, hash-chained audit ledger — SQLite port of
// server/internal/store/audit.go. The pg advisory lock becomes an IMMEDIATE
// transaction (set via _txlock=immediate): readers of the head and the
// insert are serialized, so the chain cannot fork. The DTOs come from the
// lab store via the aliases in types.go.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

func auditHash(prev, ts, actor, action, target, result, ip string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{prev, ts, actor, action, target, result, ip}, "|")))
	return hex.EncodeToString(sum[:])
}

// AppendAudit adds one entry to the chain inside an immediate transaction.
func (s *DB) AppendAudit(ctx context.Context, actorID, actorName, action, target, result, ip string) error {
	if result != "warning" && result != "failure" {
		result = "success"
	}
	if actorName == "" {
		actorName = "system"
	}
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	prev := "genesis0"
	err = tx.QueryRowContext(ctx, `SELECT hash FROM audit_entries ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	ts := Now()
	hash := auditHash(prev, ts, actorName, action, target, result, ip)
	var actorArg any
	if actorID != "" {
		actorArg = actorID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_entries
		(ts, actor_id, actor_name, action, target, result, ip, prev_hash, hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts, actorArg, actorName, action, target, result, ip, prev, hash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *DB) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	where := "WHERE TRUE"
	args := []any{}
	if f.Result != "" {
		args = append(args, f.Result)
		where += " AND result = ?"
	}
	if f.Q != "" {
		like := "%" + f.Q + "%"
		args = append(args, like, like, like, like)
		where += " AND (actor_name LIKE ? OR action LIKE ? OR target LIKE ? OR hash LIKE ?)"
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 500
	}
	args = append(args, f.Limit)
	rows, err := s.sql.QueryContext(ctx, `SELECT CAST(id AS TEXT), ts, actor_name, action, target, result, ip, prev_hash, hash
		FROM audit_entries `+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Result, &e.IP, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyAudit recomputes the chain in insertion order. It reads every entry so
// a break is reported precisely, even when the caller only requested a page.
func (s *DB) VerifyAudit(ctx context.Context) (AuditIntegrity, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, ts, actor_name, action, target, result, ip, prev_hash, hash
		FROM audit_entries ORDER BY id ASC`)
	if err != nil {
		return AuditIntegrity{}, err
	}
	defer rows.Close()

	prev := "genesis0"
	out := AuditIntegrity{OK: true, Head: prev}
	for rows.Next() {
		var e AuditEntry
		var id int64
		if err := rows.Scan(&id, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Result, &e.IP, &e.PrevHash, &e.Hash); err != nil {
			return out, err
		}
		e.ID = strconv.FormatInt(id, 10)
		want := auditHash(prev, e.TS, e.Actor, e.Action, e.Target, e.Result, e.IP)
		if e.PrevHash != prev || e.Hash != want {
			out.OK = false
			out.BrokenAt = e.ID
			out.Head = prev
			return out, nil
		}
		prev = e.Hash
		out.Entries++
	}
	out.Head = prev
	return out, rows.Err()
}
