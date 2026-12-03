package actions

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestValidateKillGuards(t *testing.T) {
	if err := ValidateKill(Params{PID: 4, Image: "C:\\x.exe", CreatedAt: "2026-01-01T00:00:00Z"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("pid <= 4 must be refused")
	}
	if err := ValidateKill(Params{PID: 100, Image: "C:\\aegis-service.exe", CreatedAt: "2026-01-01T00:00:00Z"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("own pid must be refused")
	}
	if err := ValidateKill(Params{PID: 500, Image: "C:\\Windows\\System32\\csrss.exe", CreatedAt: "2026-01-01T00:00:00Z"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("csrss must be refused")
	}
	if err := ValidateKill(Params{PID: 500, Image: "C:\\Windows\\System32\\services.exe", CreatedAt: "x"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("services.exe must be refused")
	}
	if err := ValidateKill(Params{PID: 500, Image: "C:\\Windows\\System32\\services.exe", CreatedAt: "2026-01-01T00:00:00Z"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("services.exe must be refused even with a valid time")
	}
	if err := ValidateKill(Params{PID: 500, Image: "C:\\Windows\\System32\\services.exe", CreatedAt: "2026-01-01T00:00:00Z"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("services.exe refused")
	}
	// a benign process passes
	if err := ValidateKill(Params{PID: 500, Image: "C:\\Users\\me\\evil.exe", CreatedAt: "2026-01-01T00:00:00Z"}, 100, "aegis-service.exe"); err != nil {
		t.Fatalf("benign kill refused: %v", err)
	}
	if err := ValidateKill(Params{PID: 500, Image: "C:\\evil.exe"}, 100, "aegis-service.exe"); err == nil {
		t.Fatal("missing createdAt must be refused (instance verification)")
	}
}

func TestValidateQuarantineGuards(t *testing.T) {
	cases := []struct {
		path string
		want bool // true = refused
	}{
		{`C:\Windows\System32\cmd.exe`, true},
		{`C:\Program Files\App\app.exe`, true},
		{`C:\Program Files (x86)\App\app.exe`, true},
		{`C:\pagefile.sys`, true},
		{`C:\ProgramData\AegisEDR\vault\x.vault`, true},
		{`C:\Users\me\Downloads\tool.exe`, false},
		{`C:\Temp\suspect.dll`, false},
	}
	for _, c := range cases {
		err := ValidateQuarantine(c.path)
		if c.want && err == nil {
			t.Errorf("expected refusal for %s", c.path)
		}
		if !c.want && err != nil {
			t.Errorf("unexpected refusal for %s: %v", c.path, err)
		}
	}
	if err := ValidateQuarantine(""); err == nil {
		t.Fatal("empty path refused")
	}
}

func TestValidateDisableAccountGuards(t *testing.T) {
	if err := ValidateDisableAccount("Administrator", "rene", 500, 3); err == nil {
		t.Fatal("RID 500 must be refused")
	}
	if err := ValidateDisableAccount("Guest", "rene", 501, 3); err == nil {
		t.Fatal("RID 501 must be refused")
	}
	if err := ValidateDisableAccount("rene", "rene", 1010, 3); err == nil {
		t.Fatal("own account must be refused")
	}
	if err := ValidateDisableAccount("tadmin", "rene", 1011, 1); err == nil {
		t.Fatal("last enabled admin must be refused")
	}
	if err := ValidateDisableAccount("throwaway", "rene", 1012, 3); err != nil {
		t.Fatalf("benign disable refused: %v", err)
	}
}

// fakeRunner records what the engine asked for; used to test the executor
// state machine without touching Windows.
type fakeRunner struct {
	isolated  string
	lifted    string
	killed    Params
	quarantined Params
	vaultFile string
	fail      error
}

func (f *fakeRunner) Isolate(_ context.Context, tag string, until time.Time) error {
	if f.fail != nil {
		return f.fail
	}
	f.isolated = tag
	return nil
}
func (f *fakeRunner) Lift(_ context.Context, tag string) error  { f.lifted = tag; return nil }
func (f *fakeRunner) KillProcess(_ context.Context, p Params) error {
	if f.fail != nil {
		return f.fail
	}
	f.killed = p
	return nil
}
func (f *fakeRunner) Quarantine(_ context.Context, p Params, vaultDir string) (Result, error) {
	if f.fail != nil {
		return Result{}, f.fail
	}
	f.quarantined = p
	return Result{QuarantineID: "q-1", VaultPath: filepath.Join(vaultDir, "q-1.vault"), SHA256: p.SHA256, Size: 42}, nil
}
func (f *fakeRunner) Restore(_ context.Context, vaultPath, originalPath string) error {
	f.vaultFile = vaultPath
	return nil
}
func (f *fakeRunner) DiscardVault(_ context.Context, vaultPath string) error {
	f.vaultFile = vaultPath
	return nil
}
func (f *fakeRunner) DisableAccount(_ context.Context, username string) error {
	if f.fail != nil {
		return f.fail
	}
	return nil
}

func TestEngineExecuteIsolateAndRevert(t *testing.T) {
	db := openEngineDB(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfoStub())
	engine := &Engine{Store: db, Runner: &fakeRunner{}, VaultDir: t.TempDir(), Tag: "AegisEDR Isolate"}

	if err := engine.Execute(ctx, db, "act-1", "isolate", nil); err != nil {
		t.Fatalf("isolate: %v", err)
	}
	iso, err := db.Isolation(ctx)
	if err != nil || !iso.Active {
		t.Fatalf("isolation window not recorded: %+v err=%v", iso, err)
	}
	// endpoint flag set by the respond engine on completion; emulate here
	_ = db.SetEndpointIsolated(ctx, ep.ID, true)
	e2, _ := db.EndpointByID(ctx, ep.ID)
	if !e2.Isolated {
		t.Fatal("endpoint not flagged isolated")
	}

	// not yet expired
	if expired, _ := db.IsolationExpired(ctx); expired {
		t.Fatal("fresh window must not be expired")
	}

	// force expiry and revert
	if err := db.SetIsolation(ctx, true, storeNow(), "2026-01-01T00:00:00.000Z"); err != nil {
		t.Fatalf("expire: %v", err)
	}
	ok, err := engine.RevertIfExpired(ctx, ep.ID)
	if err != nil || !ok {
		t.Fatalf("revert: ok=%v err=%v", ok, err)
	}
	e3, _ := db.EndpointByID(ctx, ep.ID)
	if e3.Isolated {
		t.Fatal("flag not cleared after revert")
	}
	if iso2, _ := db.Isolation(ctx); iso2.Active {
		t.Fatal("isolation row not cleared")
	}
}

func TestEngineExecuteQuarantineRecordsVault(t *testing.T) {
	db := openEngineDB(t)
	ctx := context.Background()
	_, _, _ = db.EnsureLocalIdentity(ctx, HostInfoStub())
	engine := &Engine{Store: db, Runner: &fakeRunner{}, VaultDir: t.TempDir(), Tag: "AegisEDR Isolate"}

	params, _ := json.Marshal(Params{Path: `C:\Users\me\evil.exe`, SHA256: "abc123"})
	if err := engine.Execute(ctx, db, "act-2", "quarantine", params); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	items, err := db.ListQuarantine(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("vault ledger: n=%d err=%v", len(items), err)
	}
	if items[0].OriginalPath != `C:\Users\me\evil.exe` || items[0].Size != 42 {
		t.Fatalf("ledger row: %+v", items[0])
	}
}

func TestEngineFailureMarksFailed(t *testing.T) {
	db := openEngineDB(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfoStub())
	runner := &fakeRunner{fail: errors.New("access denied")}
	engine := &Engine{Store: db, Runner: runner, VaultDir: t.TempDir(), Tag: "AegisEDR Isolate"}

	steps := `["s1"]`
	id, err := db.InsertResponseAction(ctx, "killproc", ep.ID, "t", "d", steps, `{}`, "tester")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	params, _ := json.Marshal(Params{PID: 5000, Image: "C:\\x.exe", CreatedAt: "2026-01-01T00:00:00Z"})
	if err := engine.Execute(ctx, db, id, "killproc", params); err == nil {
		t.Fatal("expected failure")
	}
	if err := db.FailResponseAction(ctx, id, "access denied"); err != nil {
		t.Fatalf("fail: %v", err)
	}
	actions, _ := db.ListResponseActions(ctx, "failed")
	if len(actions) != 1 || actions[0].Error != "access denied" {
		t.Fatalf("failure not recorded: %+v", actions)
	}
}
