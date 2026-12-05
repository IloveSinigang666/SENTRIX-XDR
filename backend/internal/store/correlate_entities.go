package store

// Entity-based correlation (Phase 3 XDR) - pgx twin of the service store's
// correlate_entities.go: detections sharing an entity (user/IP/domain)
// across >= 2 endpoints open or join an entity incident.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"aegis/internal/ocsf"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type detRef struct {
	endpointID string
	detID      string
	sev        string
}

// CorrelateEntities groups open detections by shared entity key; a group
// spanning >= 2 endpoints opens (or joins) an entity incident.
func (s *Store) CorrelateEntities(ctx context.Context) (created, joined int, err error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT endpoint_id, id, sev, evidence FROM detections WHERE status IN ('new','in_progress')`)
	if err != nil {
		return 0, 0, err
	}
	entityDets := map[string][]detRef{}
	for rows.Next() {
		var r detRef
		var evidence []byte
		if err := rows.Scan(&r.endpointID, &r.detID, &r.sev, &evidence); err != nil {
			rows.Close()
			return 0, 0, err
		}
		for _, key := range ocsf.EntityKeysFromEvidence(evidence) {
			entityDets[key] = append(entityDets[key], r)
		}
	}
	rows.Close()

	for key, refs := range entityDets {
		if len(refs) < 2 {
			continue
		}
		endpoints := map[string]bool{}
		detSet := map[string]detRef{}
		for _, r := range refs {
			endpoints[r.endpointID] = true
			detSet[r.detID] = r
		}
		if len(endpoints) < 2 {
			continue
		}
		sev := "low"
		for _, r := range detSet {
			if sevRank[r.sev] > sevRank[sev] {
				sev = r.sev
			}
		}
		title := "Linked activity via " + key

		var incID string
		err := s.Pool.QueryRow(ctx,
			`SELECT id FROM incidents WHERE status IN ('open','investigating') AND title = $1 LIMIT 1`,
			title).Scan(&incID)
		switch {
		case err == nil:
			inc, err := s.IncidentByID(ctx, incID)
			if err != nil {
				return created, joined, err
			}
			var existing []string
			_ = json.Unmarshal(inc.DetectionIDs, &existing)
			seen := map[string]bool{}
			for _, id := range existing {
				seen[id] = true
			}
			changed := false
			for id := range detSet {
				if !seen[id] {
					existing = append(existing, id)
					changed = true
				}
			}
			if !changed {
				continue
			}
			merged, _ := json.Marshal(existing)
			if _, err := s.Pool.Exec(ctx,
				`UPDATE incidents SET detection_ids = $1, updated_at = now() WHERE id = $2`,
				string(merged), incID); err != nil {
				return created, joined, err
			}
			joined++
		case errors.Is(err, pgx.ErrNoRows):
			idList := make([]string, 0, len(detSet))
			for id := range detSet {
				idList = append(idList, id)
			}
			detsJSON, _ := json.Marshal(idList)
			epsJSON, _ := json.Marshal(keysOf(endpoints))
			summary := fmt.Sprintf("%d detections across %d endpoints are linked by the shared entity %q - cross-endpoint entity correlation", len(idList), len(endpoints), key)
			tl, _ := json.Marshal([]map[string]any{{
				"ts":   time.Now().UTC().Format(time.RFC3339),
				"who":  "correlation-engine",
				"kind": "status",
				"text": fmt.Sprintf("Incident opened - %d detections share entity %q across %d endpoints", len(idList), key, len(endpoints)),
			}})
			if _, err := s.Pool.Exec(ctx, `INSERT INTO incidents
				(id, title, sev, status, endpoint_ids, detection_ids, summary, timeline, opened_at, updated_at)
				VALUES ($1, $2, $3, 'open', $4, $5, $6, $7, now(), now())`,
				uuid.NewString(), title, sev,
				string(epsJSON), string(detsJSON), summary, string(tl)); err != nil {
				return created, joined, err
			}
			created++
			log.Printf("correlate: entity %s linked %d detections on %d endpoints", key, len(idList), len(endpoints))
		default:
			return created, joined, err
		}
	}
	return created, joined, nil
}

func keysOf(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}
