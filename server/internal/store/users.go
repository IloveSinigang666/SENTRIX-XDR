package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, name, email, role, passwordHash string) (User, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO users (name, email, role, password_hash)
		VALUES ($1, $2, $3, $4) RETURNING id`, name, email, role, passwordHash).Scan(&id)
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// UpdateUser applies only the supplied fields. Empty strings mean "leave as is".
func (s *Store) UpdateUser(ctx context.Context, id, role, status string) (User, error) {
	ct, err := s.Pool.Exec(ctx, `UPDATE users SET
		role = COALESCE(NULLIF($2, ''), role),
		status = COALESCE(NULLIF($3, ''), status)
		WHERE id = $1`, id, role, status)
	if err != nil {
		return User{}, err
	}
	if ct.RowsAffected() == 0 {
		return User{}, ErrNotFound
	}
	return s.UserByID(ctx, id)
}

// RevokeEndpoint invalidates the agent token and marks the host offline. A
// revoked agent cannot authenticate again until it is re-enrolled.
func (s *Store) RevokeEndpoint(ctx context.Context, id string) (Endpoint, error) {
	_, hash, err := GenerateAgentToken()
	if err != nil {
		return Endpoint{}, err
	}
	ct, err := s.Pool.Exec(ctx, `UPDATE endpoints SET status = 'offline', agent_token_hash = $2 WHERE id = $1`, id, hash)
	if err != nil {
		return Endpoint{}, err
	}
	if ct.RowsAffected() == 0 {
		return Endpoint{}, ErrNotFound
	}
	return s.EndpointByID(ctx, id)
}

func (s *Store) EndpointExists(ctx context.Context, id string) error {
	var one int
	err := s.Pool.QueryRow(ctx, `SELECT 1 FROM endpoints WHERE id = $1`, id).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
