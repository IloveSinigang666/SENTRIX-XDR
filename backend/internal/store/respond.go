package store

// Postgres implementation of the respond.Store interface. The response
// engine (aegis/internal/respond) drives the state machine; this file owns
// the SQL.

import (
	"context"
	"encoding/json"
	"fmt"
)

func (s *Store) InsertResponseAction(ctx context.Context, kind, endpointID, title, detail, stepsJSON, paramsJSON, by string) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO response_actions
		(kind, endpoint_id, title, detail, status, steps, params, proposed_by)
		VALUES ($1, $2, $3, $4, 'pending', $5, $6, $7) RETURNING id`,
		kind, endpointID, title, detail, stepsJSON, paramsJSON, by).Scan(&id)
	return id, err
}

func (s *Store) StartResponseAction(ctx context.Context, id, by string) error {
	ct, err := s.Pool.Exec(ctx, `UPDATE response_actions
		SET status = 'executing', decided_by = $2, decided_at = now(), updated_at = now()
		WHERE id = $1 AND status = 'pending'`, id, by)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("action not pending")
	}
	return nil
}

func (s *Store) RejectResponseAction(ctx context.Context, id, by string) error {
	ct, err := s.Pool.Exec(ctx, `UPDATE response_actions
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

func (s *Store) ResponseActionState(ctx context.Context, id string) (kind string, total, stepIdx int, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT kind, jsonb_array_length(steps), step_idx
		FROM response_actions WHERE id = $1 AND status = 'executing'`, id).
		Scan(&kind, &total, &stepIdx)
	return kind, total, stepIdx, err
}

func (s *Store) BumpResponseStep(ctx context.Context, id string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE response_actions SET step_idx = step_idx + 1, updated_at = now()
		WHERE id = $1 AND status = 'executing'`, id)
	return err
}

func (s *Store) CompleteResponseAction(ctx context.Context, id string) (kind, endpointID string, err error) {
	if _, err := s.Pool.Exec(ctx, `UPDATE response_actions SET status = 'completed', updated_at = now() WHERE id = $1`, id); err != nil {
		return "", "", err
	}
	err = s.Pool.QueryRow(ctx, `SELECT kind, endpoint_id FROM response_actions WHERE id = $1`, id).
		Scan(&kind, &endpointID)
	return kind, endpointID, err
}

func (s *Store) ResponseActionParams(ctx context.Context, id string) (json.RawMessage, error) {
	var raw []byte
	err := s.Pool.QueryRow(ctx, `SELECT COALESCE(params, '{}') FROM response_actions WHERE id = $1`, id).Scan(&raw)
	if err != nil {
		return json.RawMessage(`{}`), err
	}
	return json.RawMessage(raw), nil
}

// FailResponseAction records a real-execution failure with its reason.
func (s *Store) FailResponseAction(ctx context.Context, id, reason string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE response_actions
		SET status = 'failed', error = $2, updated_at = now() WHERE id = $1`, id, reason)
	return err
}

func (s *Store) SetEndpointIsolated(ctx context.Context, endpointID string, isolated bool) error {
	_, err := s.Pool.Exec(ctx, `UPDATE endpoints SET isolated = $2 WHERE id = $1`, endpointID, isolated)
	return err
}

// LiftIsolation clears the endpoint flag (simulated uncontainment).
func (s *Store) LiftIsolation(ctx context.Context, endpointID string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE endpoints SET isolated = FALSE WHERE id = $1`, endpointID)
	return err
}

// compile-time assertion that the lab store implements the engine interface
var _ respondStore = (*Store)(nil)

// respondStore mirrors respond.Store without importing it (avoids a cycle;
// the real assertion lives in the respond package's test).
type respondStore interface {
	InsertResponseAction(ctx context.Context, kind, endpointID, title, detail, stepsJSON, paramsJSON, by string) (string, error)
	StartResponseAction(ctx context.Context, id, by string) error
	RejectResponseAction(ctx context.Context, id, by string) error
	ResponseActionState(ctx context.Context, id string) (kind string, total, stepIdx int, err error)
	ResponseActionParams(ctx context.Context, id string) (json.RawMessage, error)
	BumpResponseStep(ctx context.Context, id string) error
	CompleteResponseAction(ctx context.Context, id string) (kind, endpointID string, err error)
	FailResponseAction(ctx context.Context, id, reason string) error
	SetEndpointIsolated(ctx context.Context, endpointID string, isolated bool) error
	LiftIsolation(ctx context.Context, endpointID string) error
}
