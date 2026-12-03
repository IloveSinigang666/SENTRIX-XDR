package actions

// The response engine: implements respond.Executor for the desktop service.
// Each approved action walks its real steps, advancing the UI progress as it
// goes, and records quarantined-file metadata and the isolation window.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"aegis/internal/respond"
	"aegis/service/internal/store"
)

// Engine performs approved actions with the chosen Runner.
type Engine struct {
	Store    *store.DB
	Runner   Runner
	VaultDir string

	// Tag names the firewall rules so lift removes exactly ours.
	Tag string
}

// NewEngine picks the execution path: direct when this token is already
// elevated (installed service = LocalSystem), helper (UAC) otherwise.
func NewEngine(db *store.DB, helperExe, vaultDir string) *Engine {
	tag := "AegisEDR Isolate"
	var runner Runner
	if IsElevated() {
		runner = NewDirect(vaultDir)
	} else {
		runner = &Helper{ExePath: helperExe, VaultDir: vaultDir}
	}
	return &Engine{Store: db, Runner: runner, VaultDir: vaultDir, Tag: tag}
}

var _ respond.Executor = (*Engine)(nil)

// Execute drives one approved action to completion. Steps are bumped on the
// response row so the UI shows real progress; any error fails the action.
func (e *Engine) Execute(ctx context.Context, st respond.Store, actionID, kind string, raw json.RawMessage) error {
	p, err := ParseParams(raw)
	if err != nil {
		return err
	}

	switch kind {
	case "isolate":
		until := time.Now().Add(IsolationDuration)
		if err := e.Runner.Isolate(ctx, e.Tag, until); err != nil {
			return fmt.Errorf("firewall isolation: %w", err)
		}
		_ = st.BumpResponseStep(ctx, actionID)
		if err := e.Store.SetIsolation(ctx, true, store.Now(), store.FromTime(until)); err != nil {
			return fmt.Errorf("record isolation window: %w", err)
		}
		_ = st.BumpResponseStep(ctx, actionID)
		return nil

	case "killproc":
		if err := e.Runner.KillProcess(ctx, p); err != nil {
			return err
		}
		_ = st.BumpResponseStep(ctx, actionID)
		return nil

	case "quarantine":
		res, err := e.Runner.Quarantine(ctx, p, e.VaultDir)
		if err != nil {
			return err
		}
		_ = st.BumpResponseStep(ctx, actionID)
		if err := e.Store.InsertQuarantine(ctx, store.QuarantineItem{
			ID:           res.QuarantineID,
			OriginalPath: p.Path,
			SHA256:       res.SHA256,
			Size:         res.Size,
			VaultPath:    res.VaultPath,
			CreatedAt:    store.Now(),
			CreatedBy:    "response-action " + shortID(actionID),
		}); err != nil {
			return fmt.Errorf("record quarantine: %w", err)
		}
		_ = st.BumpResponseStep(ctx, actionID)
		return nil

	case "disableacct":
		if err := e.Runner.DisableAccount(ctx, p.Username); err != nil {
			return err
		}
		_ = st.BumpResponseStep(ctx, actionID)
		return nil

	default:
		return fmt.Errorf("unknown action kind %q", kind)
	}
}

// LiftIsolation removes the firewall rules, clears the isolation window and
// the endpoint flag. Wired as the lab API's lift-isolation hook.
func (e *Engine) LiftIsolation(ctx context.Context, endpointID string) error {
	if err := e.Runner.Lift(ctx, e.Tag); err != nil {
		return fmt.Errorf("firewall lift: %w", err)
	}
	if err := e.Store.SetIsolation(ctx, false, "", ""); err != nil {
		return err
	}
	return e.Store.LiftIsolation(ctx, endpointID)
}

// RevertIfExpired lifts an expired containment window. Called on service
// start and by the retention ticker (the 4h auto-revert).
func (e *Engine) RevertIfExpired(ctx context.Context, endpointID string) (bool, error) {
	expired, err := e.Store.IsolationExpired(ctx)
	if err != nil || !expired {
		return false, err
	}
	if err := e.LiftIsolation(ctx, endpointID); err != nil {
		return false, err
	}
	return true, nil
}

// Restore returns a quarantined file to its original path (vault op).
func (e *Engine) Restore(ctx context.Context, vaultPath, originalPath string) error {
	return e.Runner.Restore(ctx, vaultPath, originalPath)
}

// Discard destroys the vault copy (the ledger row is removed by the caller).
func (e *Engine) Discard(ctx context.Context, vaultPath string) error {
	return e.Runner.DiscardVault(ctx, vaultPath)
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
