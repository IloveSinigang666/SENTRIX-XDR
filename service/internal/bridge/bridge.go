// Package bridge exposes a standard http.Handler over the named-pipe protocol.
// The service keeps using net/http handlers (the full chi router from the lab
// server) without ever opening a TCP socket. Each request is authenticated
// with a freshly minted internal JWT, so the existing RBAC middleware stays
// in the path.
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"aegis/service/internal/pipe"
)

// HTTP adapts an http.Handler to a pipe.Handler. bearer supplies the
// Authorization header value (e.g. "Bearer ey...") per request.
func HTTP(h http.Handler, bearer func() string) pipe.Handler {
	return func(ctx context.Context, req pipe.Request) pipe.Response {
		method := req.Method
		if method == "" {
			method = http.MethodGet
		}
		r, err := http.NewRequestWithContext(ctx, method, req.Path, bytes.NewReader(req.Body))
		if err != nil {
			return jsonError(req.ID, http.StatusBadRequest, "bad request", err.Error())
		}
		r.Header.Set("Content-Type", "application/json")
		if bearer != nil {
			if token := bearer(); token != "" {
				r.Header.Set("Authorization", token)
			}
		}

		w := newRecorder()
		h.ServeHTTP(w, r)

		body := w.body.Bytes()
		if len(body) == 0 {
			body = []byte(`{}`)
		}
		return pipe.Response{ID: req.ID, Status: w.status, Body: json.RawMessage(body)}
	}
}

func jsonError(id string, status int, msg, detail string) pipe.Response {
	b, _ := json.Marshal(map[string]string{"error": msg, "detail": detail})
	return pipe.Response{ID: id, Status: status, Body: b}
}

type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newRecorder() *recorder {
	return &recorder{header: make(http.Header), status: http.StatusOK}
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) { r.status = status }

func (r *recorder) Write(p []byte) (int, error) { return r.body.Write(p) }
