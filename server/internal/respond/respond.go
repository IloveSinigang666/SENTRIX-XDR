// Package respond implements the simulated response workflow (locked plan
// decision: response actions never touch a real machine). An approved action
// advances through fixed steps on a timer; the isolate kind flips the
// endpoint's `isolated` flag on completion — that flag is the only shared
// state with the real inventory.
package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var stepsByKind = map[string][]string{
	"isolate": {
		"Validate containment scope",
		"Push host firewall isolation rules",
		"Confirm management channel remains reachable",
		"Record isolation in audit trail",
	},
	"quarantine": {
		"Locate affected file by hash",
		"Move file to quarantine vault",
		"Block subsequent executions",
		"Record quarantine in audit trail",
	},
	"killproc": {
		"Resolve target process instance",
		"Request agent process termination",
		"Verify process no longer running",
		"Record termination in audit trail",
	},
	"disableacct": {
		"Resolve directory account",
		"Disable account sign-in",
		"Revoke active sessions",
		"Record change in audit trail",
	},
}

// Propose creates a pending action with the fixed step list.
func Propose(ctx context.Context, pool *pgxpool.Pool, kind, endpointID, title, detail, by string) (string, error) {
	steps, ok := stepsByKind[kind]
	if !ok {
		return "", fmt.Errorf("unknown action kind %q", kind)
	}
	b, _ := json.Marshal(steps)
	var id string
	err := pool.QueryRow(ctx, `INSERT INTO response_actions
		(kind, endpoint_id, title, detail, status, steps, proposed_by)
		VALUES ($1, $2, $3, $4, 'pending', $5, $6) RETURNING id`,
		kind, endpointID, title, detail, string(b), by).Scan(&id)
	return id, err
}

// Approve starts the simulated execution.
func Approve(ctx context.Context, pool *pgxpool.Pool, id, by string) error {
	ct, err := pool.Exec(ctx, `UPDATE response_actions
		SET status = 'executing', decided_by = $2, decided_at = now(), updated_at = now()
		WHERE id = $1 AND status = 'pending'`, id, by)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("action not pending")
	}
	go advance(pool, id)
	return nil
}

func Reject(ctx context.Context, pool *pgxpool.Pool, id, by string) error {
	ct, err := pool.Exec(ctx, `UPDATE response_actions
		SET status = 'rejected', decided_by = $2, decided_at = now(), updated_at = now()
		WHERE id = $1 AND status = 'pending'`, id, by)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("action not pending")
	}
	return nil
}

// advance walks the step list server-side so progress continues even if no
// dashboard is open.
func advance(pool *pgxpool.Pool, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	for {
		var steps []byte
		var idx, total int
		var kind string
		if err := pool.QueryRow(ctx, `SELECT steps, step_idx, jsonb_array_length(steps), kind
			FROM response_actions WHERE id = $1 AND status = 'executing'`, id).
			Scan(&steps, &idx, &total, &kind); err != nil {
			return // rejected or gone
		}
		if idx >= total {
			if _, err := pool.Exec(ctx, `UPDATE response_actions SET status = 'completed', updated_at = now() WHERE id = $1`, id); err != nil {
				return
			}
			if kind == "isolate" {
				if _, err := pool.Exec(ctx, `UPDATE endpoints SET isolated = TRUE WHERE id = (
					SELECT endpoint_id FROM response_actions WHERE id = $1)`, id); err != nil {
					log.Printf("respond: isolate flag: %v", err)
				}
			}
			log.Printf("respond: action %s completed (%d steps)", id[:8], total)
			return
		}
		// one simulated step every 900ms
		time.Sleep(900 * time.Millisecond)
		if _, err := pool.Exec(ctx, `UPDATE response_actions SET step_idx = step_idx + 1, updated_at = now() WHERE id = $1 AND status = 'executing'`, id); err != nil {
			return
		}
	}
}

// LiftIsolation clears the endpoint flag (simulated uncontainment).
func LiftIsolation(ctx context.Context, pool *pgxpool.Pool, endpointID string) error {
	_, err := pool.Exec(ctx, `UPDATE endpoints SET isolated = FALSE WHERE id = $1`, endpointID)
	return err
}
