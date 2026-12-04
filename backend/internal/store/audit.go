package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// AuditEntry is one link in the append-only audit chain. Hash is SHA-256 over
// prev_hash|ts|actor|action|target|result|ip, so changing any field breaks the
// chain from that point forward.
type AuditEntry struct {
	ID       string `json:"id"`
	TS       string `json:"ts"`
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Result   string `json:"result"`
	IP       string `json:"ip"`
	PrevHash string `json:"prevHash"`
	Hash     string `json:"hash"`
}

type AuditIntegrity struct {
	OK       bool   `json:"ok"`
	Head     string `json:"head"`
	BrokenAt string `json:"brokenAt,omitempty"`
	Entries  int    `json:"entries"`
}

func auditHash(prev, ts, actor, action, target, result, ip string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{prev, ts, actor, action, target, result, ip}, "|")))
	return hex.EncodeToString(sum[:])
}

// AppendAudit serializes appends with an advisory lock so two concurrent
// requests cannot read the same head and fork the chain.
func (s *Store) AppendAudit(ctx context.Context, actorID, actorName, action, target, result, ip string) error {
	if result != "warning" && result != "failure" {
		result = "success"
	}
	if actorName == "" {
		actorName = "system"
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(846212)`); err != nil {
		return err
	}
	prev := "genesis0"
	err = tx.QueryRow(ctx, `SELECT hash FROM audit_entries ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	var ts string
	if err := tx.QueryRow(ctx, `SELECT now()::text`).Scan(&ts); err != nil {
		return err
	}
	hash := auditHash(prev, ts, actorName, action, target, result, ip)
	if _, err := tx.Exec(ctx, `INSERT INTO audit_entries
		(ts, actor_id, actor_name, action, target, result, ip, prev_hash, hash)
		VALUES ($1::timestamptz, NULLIF($2, '')::uuid, $3, $4, $5, $6, $7, $8, $9)`,
		ts, actorID, actorName, action, target, result, ip, prev, hash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type AuditFilter struct {
	Q      string
	Result string
	Limit  int
}

func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	where := "WHERE TRUE"
	args := []any{}
	if f.Result != "" {
		args = append(args, f.Result)
		where += fmt.Sprintf(" AND result = $%d", len(args))
	}
	if f.Q != "" {
		args = append(args, "%"+f.Q+"%")
		where += fmt.Sprintf(" AND (actor_name ILIKE $%d OR action ILIKE $%d OR target ILIKE $%d OR hash ILIKE $%d)",
			len(args), len(args), len(args), len(args))
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 500
	}
	args = append(args, f.Limit)
	rows, err := s.Pool.Query(ctx, `SELECT id::text, ts::text, actor_name, action, target, result, ip, prev_hash, hash
		FROM audit_entries `+where+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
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
func (s *Store) VerifyAudit(ctx context.Context) (AuditIntegrity, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, ts::text, actor_name, action, target, result, ip, prev_hash, hash
		FROM audit_entries ORDER BY id ASC`)
	if err != nil {
		return AuditIntegrity{}, err
	}
	defer rows.Close()

	prev := "genesis0"
	out := AuditIntegrity{OK: true, Head: prev}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Result, &e.IP, &e.PrevHash, &e.Hash); err != nil {
			return out, err
		}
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
