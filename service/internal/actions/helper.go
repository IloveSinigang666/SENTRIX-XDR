//go:build windows

package actions

// HelperRunner drives the elevated aegis-action.exe over its admin pipe.
// Used when the service itself is unelevated (console/dev mode): the first
// action triggers a UAC prompt via the "runas" verb, then the pipe carries
// requests. The helper is a peer of the service, so both sides speak the
// same frame protocol (4-byte LE length + JSON).

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"

	"golang.org/x/sys/windows"
)

// AdminPipe is the helper's pipe name.
const AdminPipe = `\\.\pipe\aegis-edr-admin`

type helperRequest struct {
	ID     string          `json:"id"`
	Token  string          `json:"token"`
	Action string          `json:"action"`
	Params json.RawMessage `json:"params,omitempty"`
}

type helperReply struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

// Helper spawns and talks to the elevated helper process.
type Helper struct {
	ExePath  string
	VaultDir string

	mu     sync.Mutex
	conn   PipeConnAlias
	token  string
	closed bool
}

// PipeConnAlias keeps the connection type opaque in the struct field.
type PipeConnAlias = interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}

func randomToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ensureHelper starts the elevated helper and connects, if not already.
func (h *Helper) ensureHelper(ctx context.Context) (PipeConnAlias, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errors.New("helper runner closed")
	}
	if h.conn != nil {
		// liveness: cheap no-op ping
		if err := h.ping(ctx); err == nil {
			return h.conn, nil
		}
		_ = h.conn.Close()
		h.conn = nil
	}

	sid := currentUserSID()
	h.token = randomToken()
	parent := windows.GetCurrentProcessId()
	args := fmt.Sprintf(`-serve -parent %d -token %s -client-sid %s -vault "%s"`, parent, h.token, sid, h.VaultDir)
	if err := SpawnElevated(h.ExePath, args); err != nil {
		return nil, fmt.Errorf("elevate helper (UAC declined?): %w", err)
	}

	// the helper appears once the user consents to UAC
	wait := 2 * time.Second
	deadline := time.Now().Add(45 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		if time.Now().After(deadline) {
			return nil, errors.New("elevation prompt not confirmed - approve the UAC dialog (the action stays pending; approve and re-run), or reinstall so the service runs elevated")
		}
		conn, err := winio.DialPipe(AdminPipe, &wait)
		if err == nil {
			h.conn = conn
			return conn, nil
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (h *Helper) ping(_ context.Context) error {
	conn := h.conn
	if conn == nil {
		return errors.New("no connection")
	}
	// a zero-length write would error on a dead pipe; use a real 1-byte peek
	// via a tiny read with timeout is not available on BlockingPipe - send a
	// proper ping action instead.
	reply, err := h.call(context.Background(), "ping", nil)
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (h *Helper) call(ctx context.Context, action string, params any) (helperReply, error) {
	conn := h.conn
	if conn == nil {
		return helperReply{}, errors.New("helper not connected")
	}
	var paramsJSON json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return helperReply{}, err
		}
		paramsJSON = b
	}
	req := helperRequest{ID: fmt.Sprintf("%d", time.Now().UnixNano()), Token: h.token, Action: action, Params: paramsJSON}
	payload, err := json.Marshal(req)
	if err != nil {
		return helperReply{}, err
	}

	// write with a deadline so a dead helper cannot wedge the engine
	type deadlineWriter interface{ SetWriteDeadline(time.Time) error }
	_ = ctx

	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	if dw, ok := conn.(deadlineWriter); ok {
		_ = dw.SetWriteDeadline(time.Now().Add(60 * time.Second))
	}
	if _, err := conn.Write(frame); err != nil {
		return helperReply{}, err
	}

	buf := make([]byte, 4)
	if _, err := readFull(conn, buf); err != nil {
		return helperReply{}, err
	}
	n := binary.LittleEndian.Uint32(buf)
	if n > 8<<20 {
		return helperReply{}, errors.New("helper frame too large")
	}
	body := make([]byte, n)
	if _, err := readFull(conn, body); err != nil {
		return helperReply{}, err
	}
	var reply helperReply
	if err := json.Unmarshal(body, &reply); err != nil {
		return helperReply{}, err
	}
	return reply, nil
}

func readFull(r interface{ Read([]byte) (int, error) }, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, errors.New("helper closed connection")
		}
	}
	return total, nil
}

func currentUserSID() string {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	return tu.User.Sid.String()
}

func (h *Helper) do(ctx context.Context, action string, params any) (helperReply, error) {
	if _, err := h.ensureHelper(ctx); err != nil {
		return helperReply{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	reply, err := h.call(ctx, action, params)
	if err != nil {
		// connection died - force a respawn on the next action
		if h.conn != nil {
			_ = h.conn.Close()
		}
		h.conn = nil
		return helperReply{}, err
	}
	return reply, nil
}

/* ---- Runner implementation: forward every action to the helper ---- */

func (h *Helper) Isolate(ctx context.Context, tag string, until time.Time) error {
	reply, err := h.do(ctx, "isolate", map[string]any{"tag": tag, "expiresAt": until.Format(time.RFC3339)})
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (h *Helper) Lift(ctx context.Context, tag string) error {
	reply, err := h.do(ctx, "lift", map[string]any{"tag": tag})
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (h *Helper) KillProcess(ctx context.Context, p Params) error {
	reply, err := h.do(ctx, "kill", p)
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (h *Helper) Quarantine(ctx context.Context, p Params, vaultDir string) (Result, error) {
	_ = vaultDir // helper already knows its vault dir
	reply, err := h.do(ctx, "quarantine", p)
	if err != nil {
		return Result{}, err
	}
	if !reply.OK {
		return Result{}, errors.New(reply.Error)
	}
	var res Result
	if len(reply.Result) > 0 && string(reply.Result) != "null" {
		if err := json.Unmarshal(reply.Result, &res); err != nil {
			return Result{}, err
		}
	}
	return res, nil
}

func (h *Helper) Restore(ctx context.Context, vaultPath, originalPath string) error {
	reply, err := h.do(ctx, "restore", map[string]any{"vaultPath": vaultPath, "originalPath": originalPath})
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (h *Helper) DiscardVault(ctx context.Context, vaultPath string) error {
	reply, err := h.do(ctx, "discard", map[string]any{"vaultPath": vaultPath})
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (h *Helper) DisableAccount(ctx context.Context, username string) error {
	reply, err := h.do(ctx, "disableacct", map[string]any{"username": username})
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

var _ Runner = (*Helper)(nil)
