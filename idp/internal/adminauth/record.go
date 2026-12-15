// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	Time   time.Time `json:"time"`
	Route  string    `json:"route"` // the registered pattern, never the raw path
	Status int       `json:"status"`
	// By is who showed what the route asks for: "admin token" or a service
	// account. It is "refused" for everybody else, whatever the status.
	By      string `json:"by"`
	Address string `json:"address"`
	// Of is the client, app or provider the path names.
	Of map[string]string `json:"of,omitempty"`
	// Query is the account a read asks for (?user_id=).
	Query string `json:"query_user_id,omitempty"`
	// Set is the fields of the request in recorded, and Other the names of
	// the rest.
	Set   map[string]json.RawMessage `json:"set,omitempty"`
	Other []string                   `json:"other,omitempty"`
	// Created is the id of what the call made.
	Created string `json:"created,omitempty"`
	// Outcome is what a call did when its status alone does not say, e.g.
	// "revoked" or "absent" for a role.
	Outcome string `json:"outcome,omitempty"`
}

// recorded is the request fields whose values are kept. They are settings and
// opaque ids. A field that is not here is kept by name only: secrets,
// credentials, the content of notifications.
var recorded = []string{
	"user_id", "role", "display_name", "public_key", "audiences", "long_lived", "end_old_now", "with_manager_role",
	"client_id", "client_name", "redirect_uris", "required_attributes", "attributes",
	"origins", "relays", "app_ids", "providers", "enabled", "jwks_uri", "url",
	"mode", "sector", "platform", "subject", "billable", "billable_rp", "billing_account_id", "account_id", "rp_id",
	"before", "keep", "apply",
	"app_id", "type", "app_name",
}

const (
	maxBody   = 256 << 10
	maxFields = 100
	maxValue  = 2000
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

// Close closes the record's file.
func (rec *Record) Close() error {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.f.Close()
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

// By names who made a call, once that is proven.
func By(ctx context.Context, who string) {
	if e := entryOf(ctx); e != nil {
		e.By = who
	}
}

// Outcome names what a call did.
func Outcome(ctx context.Context, outcome string) {
	if e := entryOf(ctx); e != nil {
		e.Outcome = outcome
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
		fields, err := fieldsOf(body)
		if err != nil {
			http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusBadRequest)
			_, e.Route = mux.Handler(r)
			e.Status, e.By = http.StatusBadRequest, "refused"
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
			if e.By == "" {
				e.By = "refused" // and nothing of what a stranger wrote
			} else {
				e.take(r, fields)
			}
			rec.write(e)
			if p != nil {
				panic(p)
			}
		}()
		mux.ServeHTTP(sw, r)
	})
}

// field is one top-level field of a request.
type field struct {
	name  string
	value json.RawMessage
}

var (
	errTwice = errors.New("a field is there twice")
	errMany  = errors.New("too many fields")
)

// fieldsOf reads the fields as the handlers do: of the first JSON value, names
// compared by Unicode folding. A handler takes the last of two names that are
// the same to it, so a request with two is refused: the record could keep the
// other one. What is no JSON object has no fields.
func fieldsOf(body []byte) ([]field, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil
	}
	var out []field
	for dec.More() {
		t, err := dec.Token()
		name, ok := t.(string)
		if err != nil || !ok {
			return nil, nil // the handler refuses it
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil
		}
		if len(out) == maxFields {
			return nil, errMany
		}
		if slices.ContainsFunc(out, func(f field) bool { return strings.EqualFold(f.name, name) }) {
			return nil, errTwice
		}
		out = append(out, field{name, v})
	}
	return out, nil
}

// take keeps what a call asked for.
func (e *Entry) take(r *http.Request, fields []field) {
	e.Query = cut(r.URL.Query().Get("user_id"))
	for _, f := range fields {
		i := slices.IndexFunc(recorded, func(k string) bool { return strings.EqualFold(k, f.name) })
		if i < 0 {
			e.Other = append(e.Other, cut(f.name))
			continue
		}
		v := f.value
		if len(v) > maxValue {
			v, _ = json.Marshal(string(v[:maxValue]) + "…")
		}
		if e.Set == nil {
			e.Set = map[string]json.RawMessage{}
		}
		e.Set[recorded[i]] = v
	}
	slices.Sort(e.Other)
}

func cut(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
