//go:build windows

package pipe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func uniquePipe(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\aegis-edr-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

func callPipe(t *testing.T, name string, req Request) Response {
	t.Helper()
	conn, err := winio.DialPipe(name, nil)
	if err != nil {
		t.Fatalf("dial pipe: %v", err)
	}
	defer conn.Close()

	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := conn.Write(append(header[:], payload...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatalf("read header: %v", err)
	}
	n := binary.LittleEndian.Uint32(header[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read body: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(buf, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp
}

func TestPipeRoundTrip(t *testing.T) {
	name := uniquePipe(t)
	srv, err := Listen(name, func(_ context.Context, req Request) Response {
		if req.Path != "/healthz" {
			return Response{Status: 404, Body: json.RawMessage(`{"error":"not found"}`)}
		}
		return Response{Status: 200, Body: json.RawMessage(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	if !strings.HasPrefix(srv.Addr(), `\\.\pipe\`) {
		t.Fatalf("expected a pipe address, got %q", srv.Addr())
	}

	resp := callPipe(t, name, Request{ID: "1", Method: "GET", Path: "/healthz"})
	if resp.Status != 200 || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.ID != "1" {
		t.Fatalf("response id not echoed: %q", resp.ID)
	}
}

// TestNoTCPListeners is the product-level guarantee: while the pipe server is
// running, the process owns no listening TCP sockets.
func TestNoTCPListeners(t *testing.T) {
	name := uniquePipe(t)
	srv, err := Listen(name, func(_ context.Context, _ Request) Response {
		return Response{Status: 200, Body: json.RawMessage(`{}`)}
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	callPipe(t, name, Request{ID: "1", Method: "GET", Path: "/healthz"})

	listeners, err := listeningTCPPIDs()
	if err != nil {
		t.Skipf("netstat unavailable: %v", err)
	}
	if addr, ok := listeners[os.Getpid()]; ok {
		t.Fatalf("process %d owns a listening TCP socket on %s", os.Getpid(), addr)
	}
}

func listeningTCPPIDs() (map[int]string, error) {
	out, err := exec.Command("netstat", "-ano", "-p", "tcp").Output()
	if err != nil {
		return nil, err
	}
	found := map[int]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.EqualFold(fields[3], "LISTENING") {
			continue
		}
		pid, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			continue
		}
		found[pid] = fields[1]
	}
	return found, nil
}
