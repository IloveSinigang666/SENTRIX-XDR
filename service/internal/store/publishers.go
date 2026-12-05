package store

// Publisher trust (Phase 0): a self-learning allowlist of embedded
// Authenticode signers. A publisher becomes trusted after enough distinct
// signed images are observed; unsigned helpers inside their install dirs are
// trusted by directory. See detect.exclusionMatcher.isTrusted.

import (
	"context"
	"database/sql"
	"encoding/json"
)

// maxPublisherImages bounds the per-publisher image list (JSON column).
const maxPublisherImages = 32

// LearnPublisher records one signed image for a publisher (idempotent per
// image; appends until the cap, refreshing last_seen otherwise).
func (s *DB) LearnPublisher(ctx context.Context, publisher, image string) error {
	now := Now()
	var imagesJSON string
	err := s.sql.QueryRowContext(ctx,
		`SELECT images FROM known_publishers WHERE publisher = ?`, publisher).Scan(&imagesJSON)
	if err != nil {
		if err == sql.ErrNoRows {
			images, _ := json.Marshal([]string{image})
			_, err = s.sql.ExecContext(ctx,
				`INSERT INTO known_publishers (publisher, images, first_seen, last_seen, sample_image)
				 VALUES (?, ?, ?, ?, ?)`, publisher, string(images), now, now, image)
			return err
		}
		return err
	}
	var images []string
	if err := json.Unmarshal([]byte(imagesJSON), &images); err != nil {
		images = nil
	}
	for _, im := range images {
		if im == image {
			_, err = s.sql.ExecContext(ctx,
				`UPDATE known_publishers SET last_seen = ? WHERE publisher = ?`, now, publisher)
			return err
		}
	}
	if len(images) >= maxPublisherImages {
		images = images[len(images)-maxPublisherImages:]
	}
	images = append(images, image)
	upd, err := json.Marshal(images)
	if err != nil {
		return err
	}
	_, err = s.sql.ExecContext(ctx,
		`UPDATE known_publishers SET images = ?, last_seen = ? WHERE publisher = ?`,
		string(upd), now, publisher)
	return err
}

// TrustedPublishers returns publisher -> distinct known image paths for the
// trust evaluation in the detection engine.
func (s *DB) TrustedPublishers(ctx context.Context) (map[string][]string, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT publisher, images FROM known_publishers`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var pub, imagesJSON string
		if err := rows.Scan(&pub, &imagesJSON); err != nil {
			return nil, err
		}
		var images []string
		_ = json.Unmarshal([]byte(imagesJSON), &images)
		out[pub] = images
	}
	return out, rows.Err()
}

// PublisherInfo is one row for the Settings > Exclusions "learned" section.
type PublisherInfo struct {
	Publisher  string   `json:"publisher"`
	Images     int      `json:"images"`
	FirstSeen  string   `json:"firstSeen"`
	LastSeen   string   `json:"lastSeen"`
	SamplePath string   `json:"samplePath"`
	Trusted    bool     `json:"trusted"`
}

// ListPublishers returns the learned publishers for the UI.
func (s *DB) ListPublishers(ctx context.Context) ([]PublisherInfo, error) {
	rows, err := s.sql.QueryContext(ctx,
		`SELECT publisher, images, first_seen, last_seen, sample_image FROM known_publishers ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PublisherInfo{}
	for rows.Next() {
		var p PublisherInfo
		var imagesJSON string
		if err := rows.Scan(&p.Publisher, &imagesJSON, &p.FirstSeen, &p.LastSeen, &p.SamplePath); err != nil {
			return nil, err
		}
		var images []string
		_ = json.Unmarshal([]byte(imagesJSON), &images)
		p.Images = len(images)
		p.Trusted = p.Images >= 3
		out = append(out, p)
	}
	return out, rows.Err()
}

// ClearPublishers forgets the learned trust (audit-logged by the caller).
func (s *DB) ClearPublishers(ctx context.Context) error {
	_, err := s.sql.ExecContext(ctx, `DELETE FROM known_publishers`)
	return err
}
