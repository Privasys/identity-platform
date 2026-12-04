// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/caller"
)

// Entry is one call to an operator's route.
type Entry struct {
	Time    time.Time `json:"time"`
	Route   string    `json:"route"` // the registered pattern, never the raw path
	Status  int       `json:"status"`
	By      string    `json:"by"` // "admin token", a service account, or "refused"
	Address string    `json:"address"`
	// Of is the client, app or provider the path names.
	Of map[string]string `json:"of,omitempty"`
	// Set is the fields of the request in recorded, and Other the names of
	// the rest.
	Set   map[string]json.RawMessage `json:"set,omitempty"`
	Other []string                   `json:"other,omitempty"`
	// Created is the id of what the call made.
	Created string `json:"created,omitempty"`
}

// recorded is the request fields whose values are kept. They are settings and
// opaque ids. A field that is not here is kept by name only: secrets,
// credentials, the content of notifications.
var recorded = []string{
	"user_id", "role", "display_name",
	"client_id", "client_name", "redirect_uris", "required_attributes", "attributes",
	"origins", "relays", "app_ids", "providers", "enabled", "jwks_uri", "url",
	"mode", "sector", "platform", "subject", "billable", "billable_rp", "billing_account_id", "account_id", "rp_id",
	"before", "keep", "apply",
	"app_id", "type",
}

const (
	maxBody  = 256 << 10
	maxValue = 2000
)

// isOperators reports whether a registered pattern is one of the operator's
// routes. A new route under /admin or /clients is one without being named here.
func isOperators(pattern string) bool {
	_, path, _ := strings.Cut(pattern, " ")
	if pattern == "GET /clients/{id}/attributes" {
		return false // public
	}
	return path == "/admin" || strings.HasPrefix(path, "/admin/") ||
		path == "/clients" || strings.HasPrefix(path, "/clients/")
}

// Record is the file of entries, one JSON object a line. It lies beside the
// database, so it outlives the container.
type Record struct {
	mu sync.Mutex
	f  *os.File
}

// OpenRecord opens the record for appending.
func OpenRecord(path string) (*Record, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Record{f: f}, nil
}

func (rec *Record) write(e *Entry) {
	line, err := json.Marshal(e)
	if err == nil {
		rec.mu.Lock()
		_, err = rec.f.Write(append(line, '\n'))
		rec.mu.Unlock()
	}
	if err != nil {
		log.Printf("ADMIN RECORD NOT WRITTEN: %v: %s", err, line)
	}
}

type entryKey struct{}

func entryOf(ctx context.Context) *Entry {
	e, _ := ctx.Value(entryKey{}).(*Entry)
	return e
}

// By names who made a call that does not carry the admin token.
func By(ctx context.Context, who string) {
	if e := entryOf(ctx); e != nil {
		e.By = who
	}
}

// Created names what a call made.
func Created(ctx context.Context, id string) {
	if e := entryOf(ctx); e != nil {
		e.Created = id
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Wrap records every call mux answers on one of the operator's routes, refused
// ones too.
func (rec *Record) Wrap(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); !isOperators(pattern) {
			mux.ServeHTTP(w, r)
			return
		}
		e := &Entry{Time: time.Now().UTC(), Address: caller.Address(r)}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(body) > maxBody {
			http.Error(w, `{"error":"request too large"}`, http.StatusRequestEntityTooLarge)
			_, e.Route = mux.Handler(r)
			e.Status, e.By = http.StatusRequestEntityTooLarge, "refused"
			rec.write(e)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), entryKey{}, e))
		r.Body = io.NopCloser(bytes.NewReader(body))
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			// A handler that panics is recorded too.
			p := recover()
			e.Route, e.Status = r.Pattern, sw.status
			switch {
			case p != nil:
				e.Status = http.StatusInternalServerError
			case e.Status == 0:
				e.Status = http.StatusOK
			}
			for _, k := range []string{"id", "app_id", "provider"} {
				if v := r.PathValue(k); v != "" {
					if e.Of == nil {
						e.Of = map[string]string{}
					}
					e.Of[k] = cut(v)
				}
			}
			if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
				e.By = "refused" // and nothing of what a stranger wrote
			} else {
				if e.By == "" {
					e.By = "admin token"
				}
				e.take(r, body)
			}
			rec.write(e)
			if p != nil {
				panic(p)
			}
		}()
		mux.ServeHTTP(sw, r)
	})
}

// take keeps what a call asked for.
func (e *Entry) take(r *http.Request, body []byte) {
	fields := map[string]json.RawMessage{}
	// As the handlers read it: the first JSON value, field names in any case.
	_ = json.NewDecoder(bytes.NewReader(body)).Decode(&fields)
	if u := r.URL.Query().Get("user_id"); u != "" {
		fields["user_id"], _ = json.Marshal(u)
	}
	for name, v := range fields {
		k := strings.ToLower(name)
		if !slices.Contains(recorded, k) {
			e.Other = append(e.Other, cut(k))
			continue
		}
		if len(v) > maxValue {
			v, _ = json.Marshal(string(v[:maxValue]) + "…")
		}
		if e.Set == nil {
			e.Set = map[string]json.RawMessage{}
		}
		e.Set[k] = v
	}
	slices.Sort(e.Other)
}

func cut(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
