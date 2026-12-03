// Package pipe serves the local JSON protocol over a Windows named pipe.
// There is no TCP listener anywhere in the process.
package pipe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/Microsoft/go-winio"
)

// MaxFrame bounds a single request or response.
const MaxFrame = 8 << 20

// Request is one call from the Tauri shell.
type Request struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// Response is the reply for one Request.
type Response struct {
	ID     string          `json:"id"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
	Error  string          `json:"error,omitempty"`
}

// Handler processes one request.
type Handler func(ctx context.Context, req Request) Response

// Server accepts named-pipe connections and dispatches frames.
type Server struct {
	listener net.Listener
	handler  Handler
	conns    atomic.Int64
}

// DefaultSecurityDescriptor grants System + Administrators full control and
// interactive users read/write. The service maps callers to roles by token.
const DefaultSecurityDescriptor = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)"

// Listen starts a pipe server. Use a name such as `\\.\pipe\aegis-edr-control`.
func Listen(name string, h Handler) (*Server, error) {
	if h == nil {
		return nil, errors.New("pipe: nil handler")
	}
	l, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: DefaultSecurityDescriptor,
		MessageMode:        false,
	})
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", name, err)
	}
	return &Server{listener: l, handler: h}, nil
}

// Addr reports the pipe path.
func (s *Server) Addr() string { return s.listener.Addr().String() }

// Serve accepts connections until the listener is closed.
func (s *Server) Serve() error {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.conns.Add(1)
		go func() {
			defer s.conns.Add(-1)
			s.handle(conn)
		}()
	}
}

// Close stops the listener.
func (s *Server) Close() error { return s.listener.Close() }

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				log.Printf("pipe: read header: %v", err)
			}
			return
		}
		n := binary.LittleEndian.Uint32(lenBuf[:])
		if n == 0 || n > MaxFrame {
			log.Printf("pipe: rejecting frame of %d bytes", n)
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			log.Printf("pipe: read body: %v", err)
			return
		}

		var req Request
		if err := json.Unmarshal(payload, &req); err != nil {
			_ = writeFrame(conn, Response{Status: 400, Body: json.RawMessage(`{"error":"malformed request"}`), Error: err.Error()})
			continue
		}

		resp := s.invoke(req)
		if err := writeFrame(conn, resp); err != nil {
			log.Printf("pipe: write response: %v", err)
			return
		}
	}
}

func (s *Server) invoke(req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("pipe: handler panic: %v", r)
			resp = Response{ID: req.ID, Status: 500, Body: json.RawMessage(`{"error":"internal error"}`)}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	resp = s.handler(ctx, req)
	resp.ID = req.ID
	return resp
}

func writeFrame(w io.Writer, resp Response) error {
	if resp.Body == nil {
		resp.Body = json.RawMessage(`{}`)
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(payload) > MaxFrame {
		payload, _ = json.Marshal(Response{ID: resp.ID, Status: 500, Body: json.RawMessage(`{"error":"response too large"}`)})
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}
