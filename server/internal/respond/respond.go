// Package respond implements the response workflow (Phase 1: the simulated
// stepper from the lab build; Phase 4 swaps the step executor for real
// actions without touching callers). The SQL lives in the store layer -
// this package only orchestrates the state machine over the Store
// interface, so the same flow runs against Postgres (lab) and SQLite
// (desktop service).
package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"
)

// Store is the persistence surface the response engine needs. Implemented
// by aegis/internal/store (Postgres) and aegis/service/internal/store
// (SQLite).
type Store interface {
	// InsertResponseAction creates a pending action with the fixed step list.
	InsertResponseAction(ctx context.Context, kind, endpointID, title, detail, stepsJSON, paramsJSON, by string) (string, error)
	// StartResponseAction moves pending -> executing; error when not pending.
	StartResponseAction(ctx context.Context, id, by string) error
	// RejectResponseAction moves pending -> rejected; error when not pending.
	RejectResponseAction(ctx context.Context, id, by string) error
	// ResponseActionState reads the execution cursor for an executing action.
	ResponseActionState(ctx context.Context, id string) (kind string, total, stepIdx int, err error)
	// ResponseActionParams reads the structured targets stored with a proposal.
	ResponseActionParams(ctx context.Context, id string) (json.RawMessage, error)
	// BumpResponseStep advances the cursor while still executing.
	BumpResponseStep(ctx context.Context, id string) error
	// CompleteResponseAction marks the action completed and returns the kind
	// and endpoint so post-completion effects (isolate flag) can be applied.
	CompleteResponseAction(ctx context.Context, id string) (kind, endpointID string, err error)
	// FailResponseAction records a real-execution failure with its reason.
	FailResponseAction(ctx context.Context, id, reason string) error
	// SetEndpointIsolated flips the shared isolation flag.
	SetEndpointIsolated(ctx context.Context, endpointID string, isolated bool) error
	// LiftIsolation clears the flag (the API's lift endpoint).
	LiftIsolation(ctx context.Context, endpointID string) error
}

// Executor performs one approved action for real. The desktop service
// supplies one (firewall / process / vault / account); the lab deployment
// passes nil and keeps the simulated stepper.
type Executor interface {
	// Execute walks the action to completion. It must set step progress via
	// st.BumpResponseStep and finish by returning; the engine marks the
	// action completed (nil error) or failed (error reason).
	Execute(ctx context.Context, st Store, actionID, kind string, params json.RawMessage) error
}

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
func Propose(ctx context.Context, st Store, kind, endpointID, title, detail string, params json.RawMessage, by string) (string, error) {
	steps, ok := stepsByKind[kind]
	if !ok {
		return "", fmt.Errorf("unknown action kind %q", kind)
	}
	b, _ := json.Marshal(steps)
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	return st.InsertResponseAction(ctx, kind, endpointID, title, detail, string(b), string(params), by)
}

// Approve starts the execution: the real executor when one is installed
// (desktop), otherwise the simulated stepper (lab).
func Approve(ctx context.Context, st Store, id, by string, exec Executor) error {
	if err := st.StartResponseAction(ctx, id, by); err != nil {
		return err
	}
	if exec != nil {
		go runExecutor(ctx, st, exec, id)
		return nil
	}
	go advance(ctx, st, id)
	return nil
}

// runExecutor drives a real action and records its outcome. Progress steps
// are advanced by the executor itself through st.BumpResponseStep; a panic
// becomes a failed action, never a crash.
func runExecutor(ctx context.Context, st Store, exec Executor, id string) {
	kind, _, _, err := st.ResponseActionState(ctx, id)
	if err != nil {
		return // no longer executing
	}
	var params json.RawMessage
	if p, err := st.ResponseActionParams(ctx, id); err == nil {
		params = p
	}
	defer func() {
		if r := recover(); r != nil {
			_ = st.FailResponseAction(context.WithoutCancel(ctx), id, fmt.Sprintf("internal error: %v", r))
		}
	}()
	if err := exec.Execute(ctx, st, id, kind, params); err != nil {
		_ = st.FailResponseAction(context.WithoutCancel(ctx), id, err.Error())
		return
	}
	doneKind, endpointID, err := st.CompleteResponseAction(ctx, id)
	if err != nil {
		return
	}
	if doneKind == "isolate" && endpointID != "" {
		if err := st.SetEndpointIsolated(ctx, endpointID, true); err != nil {
			log.Printf("respond: isolate flag: %v", err)
		}
	}
}

func Reject(ctx context.Context, st Store, id, by string) error {
	return st.RejectResponseAction(ctx, id, by)
}

// advance walks the step list server-side so progress continues even if no
// dashboard is open.
func advance(parent context.Context, st Store, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Minute)
	defer cancel()
	for {
		kind, total, idx, err := st.ResponseActionState(ctx, id)
		if err != nil {
			return // rejected or gone
		}
		if idx >= total {
			doneKind, endpointID, err := st.CompleteResponseAction(ctx, id)
			if err != nil {
				return
			}
			if doneKind == "isolate" && endpointID != "" {
				if err := st.SetEndpointIsolated(ctx, endpointID, true); err != nil {
					log.Printf("respond: isolate flag: %v", err)
				}
			}
			log.Printf("respond: action %s completed (%d steps)", shortID(id), total)
			return
		}
		// one simulated step every 900ms
		time.Sleep(900 * time.Millisecond)
		if err := st.BumpResponseStep(ctx, id); err != nil {
			return
		}
		_ = kind
	}
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// LiftIsolation clears the endpoint flag (simulated uncontainment).
func LiftIsolation(ctx context.Context, st Store, endpointID string) error {
	return st.LiftIsolation(ctx, endpointID)
}
