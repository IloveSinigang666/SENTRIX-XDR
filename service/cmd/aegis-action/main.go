// aegis-action is the elevated response helper. The (unelevated) desktop
// service launches it via the UAC "runas" verb when a destructive action is
// approved; the helper serves the admin pipe and performs firewall
// isolation, process termination, quarantine vaulting and account disables
// with the exact same code as the in-process direct executor.
//
// Trust model (v1): the pipe ACL admits SYSTEM, Administrators and the
// consenting user; every frame must carry the one-time token the service
// generated at spawn. A local admin can perform all of these operations by
// hand anyway — the helper's job is consent + auditability, not malware
// defense.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"aegis/service/internal/actions"
)

type request struct {
	ID     string          `json:"id"`
	Token  string          `json:"token"`
	Action string          `json:"action"`
	Params json.RawMessage `json:"params,omitempty"`
}

type reply struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

func main() {
	serve := flag.Bool("serve", false, "serve the admin pipe (default mode)")
	parent := flag.Uint64("parent", 0, "service PID that spawned us (exit when it exits)")
	token := flag.String("token", "", "one-time shared secret from the service")
	clientSID := flag.String("client-sid", "", "SID allowed to connect (the service user)")
	vault := flag.String("vault", "", "quarantine vault directory")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("aegis-action: ")
	if !*serve {
		log.Fatalf("nothing to do: pass -serve")
	}
	if *token == "" || *vault == "" {
		log.Fatalf("-token and -vault are required")
	}

	vaultDir, err := filepath.Abs(*vault)
	if err != nil {
		log.Fatalf("vault path: %v", err)
	}
	vaultPath = vaultDir
	exec := actions.NewDirect(vaultDir)

	// pipe ACL: SYSTEM + Administrators + the one service user
	sddl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if *clientSID != "" {
		sddl += fmt.Sprintf("(A;;GA;;;%s)", *clientSID)
	}

	l, err := winio.ListenPipe(actions.AdminPipe, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
	})
	if err != nil {
		log.Fatalf("listen %s: %v", actions.AdminPipe, err)
	}
	defer l.Close()
	log.Printf("elevated helper ready · vault %s", vaultDir)

	// exit when the spawning service goes away (best effort)
	parentDone := make(chan struct{})
	if *parent > 0 {
		go func() {
			for {
				h, err := os.FindProcess(int(*parent))
				if err != nil {
					return
				}
				// Windows has no wait-by-PID without an OpenProcess SYNCHRONIZE
				// handle; poll existence cheaply.
				if !processAlive(uint32(*parent)) {
					_ = h
					close(parentDone)
					return
				}
				time.Sleep(3 * time.Second)
			}
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-parentDone:
			log.Printf("parent service exited; helper closing")
			return
		default:
		}
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept: %v", err)
			time.Sleep(500 * time.Millisecond)
			continue
		}
		serveConn(conn, exec, *token)
	}
}

func serveConn(conn io.ReadWriteCloser, exec *actions.Direct, token string) {
	defer conn.Close()
	for {
		var header [4]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		n := binary.LittleEndian.Uint32(header[:])
		if n == 0 || n > 8<<20 {
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		var req request
		if err := json.Unmarshal(payload, &req); err != nil {
			_ = writeReply(conn, reply{OK: false, Error: "bad frame"})
			continue
		}
		if req.Token != token {
			_ = writeReply(conn, reply{ID: req.ID, OK: false, Error: "bad token"})
			return // wrong token: drop the connection entirely
		}
		resp := runAction(req, exec)
		if err := writeReply(conn, resp); err != nil {
			return
		}
		if req.Action == "shutdown" {
			os.Exit(0)
		}
	}
}

func runAction(req request, exec *actions.Direct) (resp reply) {
	defer func() {
		if r := recover(); r != nil {
			resp = reply{ID: req.ID, OK: false, Error: fmt.Sprintf("helper panic: %v", r)}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	switch req.Action {
	case "ping":
		return reply{ID: req.ID, OK: true}
	case "isolate":
		var p struct {
			Tag       string `json:"tag"`
			ExpiresAt string `json:"expiresAt"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		until := time.Now().Add(actions.IsolationDuration)
		if p.ExpiresAt != "" {
			if t, err := time.Parse(time.RFC3339, p.ExpiresAt); err == nil {
				until = t
			}
		}
		if err := exec.Isolate(ctx, p.Tag, until); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		b, _ := json.Marshal(actions.Result{ExpiresAt: until.Format(time.RFC3339)})
		return reply{ID: req.ID, OK: true, Result: b}
	case "lift":
		var p struct{ Tag string }
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := exec.Lift(ctx, p.Tag); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		return reply{ID: req.ID, OK: true}
	case "kill":
		var p actions.Params
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := exec.KillProcess(ctx, p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		return reply{ID: req.ID, OK: true}
	case "quarantine":
		var p actions.Params
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		res, err := exec.Quarantine(ctx, p, vaultDirOf())
		if err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		b, _ := json.Marshal(res)
		return reply{ID: req.ID, OK: true, Result: b}
	case "restore":
		var p struct{ VaultPath, OriginalPath string }
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := exec.Restore(ctx, p.VaultPath, p.OriginalPath); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		return reply{ID: req.ID, OK: true}
	case "discard":
		var p struct{ VaultPath string }
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := exec.DiscardVault(ctx, p.VaultPath); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		return reply{ID: req.ID, OK: true}
	case "disableacct":
		var p actions.Params
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := exec.DisableAccount(ctx, p.Username); err != nil {
			return reply{ID: req.ID, OK: false, Error: err.Error()}
		}
		return reply{ID: req.ID, OK: true}
	default:
		return reply{ID: req.ID, OK: false, Error: "unknown action " + req.Action}
	}
}

func writeReply(conn io.Writer, r reply) error {
	payload, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := conn.Write(header[:]); err != nil {
		return err
	}
	_, err = conn.Write(payload)
	return err
}

// vaultDirOf reads the -vault flag (captured at start).
var vaultPath string

func vaultDirOf() string { return vaultPath }

func processAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	_ = windows.CloseHandle(h)
	return true
}
