package store

// Collector-side persistence: channel bookmarks, retention pruning and the
// machine-fact refresh the local endpoint row gets on every start.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"
)

/* ---------------- bookmarks ---------------- */

// Bookmark returns the stored cursor for one channel (0 when unseen).
func (s *DB) Bookmark(ctx context.Context, channel string) (uint64, error) {
	var raw sql.NullString
	err := s.sql.QueryRowContext(ctx, `SELECT bookmark FROM collector_state WHERE channel = ?`, channel).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !raw.Valid || raw.String == "" {
		return 0, nil
	}
	var v uint64
	if _, err := fmt.Sscanf(raw.String, "%d", &v); err != nil {
		return 0, nil // unreadable cursor restarts the channel; safer than failing
	}
	return v, nil
}

// SetBookmark persists one channel cursor (upsert).
func (s *DB) SetBookmark(ctx context.Context, channel string, recordID uint64) error {
	_, err := s.sql.ExecContext(ctx, `INSERT INTO collector_state (channel, bookmark, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT (channel) DO UPDATE SET bookmark = excluded.bookmark, updated_at = excluded.updated_at`,
		channel, fmt.Sprintf("%d", recordID), Now())
	return err
}

// SetBookmarks persists a batch of cursors in one transaction.
func (s *DB) SetBookmarks(ctx context.Context, bookmarks map[string]uint64) error {
	if len(bookmarks) == 0 {
		return nil
	}
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := Now()
	for channel, id := range bookmarks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO collector_state (channel, bookmark, updated_at)
			VALUES (?, ?, ?)
			ON CONFLICT (channel) DO UPDATE SET bookmark = excluded.bookmark, updated_at = excluded.updated_at`,
			channel, fmt.Sprintf("%d", id), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AllBookmarks returns every persisted channel cursor.
func (s *DB) AllBookmarks(ctx context.Context) (map[string]uint64, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT channel, COALESCE(bookmark, '') FROM collector_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]uint64{}
	for rows.Next() {
		var ch, raw string
		if err := rows.Scan(&ch, &raw); err != nil {
			return nil, err
		}
		var v uint64
		if _, err := fmt.Sscanf(raw, "%d", &v); err == nil {
			out[ch] = v
		}
	}
	return out, rows.Err()
}

/* ---------------- retention ---------------- */

// DBBytes reports the current size of the database file plus its WAL. SQLite
// reports logical pages; the on-disk bytes are what the retention cap limits.
func (s *DB) DBBytes() int64 {
	total := fileSize(s.path)
	if total < 0 {
		return 0
	}
	if w := fileSize(s.path + "-wal"); w > 0 {
		total += w
	}
	if sh := fileSize(s.path + "-shm"); sh > 0 {
		total += sh
	}
	return total
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return fi.Size()
}

// PruneEvents deletes events older than maxAge and, while the database still
// exceeds maxBytes, the oldest remaining rows. Rows are deleted in bounded
// batches so one prune pass never holds the write lock for long. Returns the
// number of rows removed.
func (s *DB) PruneEvents(ctx context.Context, maxAge time.Duration, maxBytes int64) (int64, error) {
	var removed int64

	if maxAge > 0 {
		cutoff := FromTime(time.Now().Add(-maxAge))
		for {
			res, err := s.sql.ExecContext(ctx, `DELETE FROM events WHERE rowid IN (
				SELECT rowid FROM events WHERE ts < ? LIMIT 5000)`, cutoff)
			if err != nil {
				return removed, fmt.Errorf("age prune: %w", err)
			}
			n, _ := res.RowsAffected()
			removed += n
			if n < 5000 {
				break
			}
			if err := ctx.Err(); err != nil {
				return removed, nil
			}
		}
	}

	if maxBytes > 0 {
		for s.DBBytes() > maxBytes {
			res, err := s.sql.ExecContext(ctx, `DELETE FROM events WHERE rowid IN (
				SELECT rowid FROM events ORDER BY ts ASC LIMIT 2000)`)
			if err != nil {
				return removed, fmt.Errorf("size prune: %w", err)
			}
			n, _ := res.RowsAffected()
			removed += n
			if n == 0 {
				break // nothing left to delete
			}
			if err := ctx.Err(); err != nil {
				return removed, nil
			}
		}
	}
	return removed, nil
}

// Checkpoint truncates the WAL into the main database file (after prunes, so
// the on-disk size actually shrinks).
func (s *DB) Checkpoint(ctx context.Context) error {
	_, err := s.sql.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// Vacuum rebuilds the database file, reclaiming space after large deletes.
// Must not run inside a transaction; expensive on big databases, so callers
// schedule it rarely.
func (s *DB) Vacuum(ctx context.Context) error {
	_, err := s.sql.ExecContext(ctx, `VACUUM`)
	return err
}

/* ---------------- host facts ---------------- */

// UpdateHostFacts refreshes the local endpoint row with current machine
// details (OS version/build, arch, IP) on every service start.
func (s *DB) UpdateHostFacts(ctx context.Context, h HostInfo) error {
	_, ep, err := s.EnsureLocalIdentity(ctx, h)
	if err != nil {
		return err
	}
	if _, err := s.sql.ExecContext(ctx, `UPDATE endpoints SET
		os_version = COALESCE(?, os_version),
		os_build = COALESCE(?, os_build),
		arch = COALESCE(?, arch),
		ip = COALESCE(?, ip)
		WHERE id = ?`,
		nullString(h.OSVersion), nullString(h.Build), nullString(h.Arch), nullString(h.IP), ep.ID); err != nil {
		return err
	}
	return nil
}
