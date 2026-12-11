// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package exportrole

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Privasys/idp/internal/store"
)

// EventsPath is the control plane's route for export role events. It emails
// the app's owner and keeps no role state; it is idempotent on grant_id and
// event.
const EventsPath = "/api/v1/internal/app-export-role-events"

// EventsSub is the subject of the token privasys.id sends its events with.
// It names no person and no service account: the control plane accepts it,
// with the role EventsRole(audience), on this route only.
const EventsSub = "privasys-id:app-export-role-events"

// EventsRole is the only role on that token.
func EventsRole(audience string) string { return audience + ":idp-events" }

// Target is the control plane of one platform audience.
type Target struct {
	URL string
}

// TokenFunc mints the short-lived token for one audience's control plane.
type TokenFunc func(audience string) (string, error)

// Outbox keeps events until their platform's control plane takes them, so an
// outage never loses the owner's notice and never blocks a grant.
type Outbox struct {
	db      *store.DB
	targets map[string]Target // by audience
	token   TokenFunc
	http    *http.Client
	now     func() time.Time
}

// NewOutbox creates its table. An audience without a target keeps its events
// in the chain only.
func NewOutbox(db *store.DB, targets map[string]Target, token TokenFunc, client *http.Client) (*Outbox, error) {
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS export_role_outbox (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			audience     TEXT NOT NULL,
			body         TEXT NOT NULL,
			attempts     INTEGER NOT NULL DEFAULT 0,
			next_at      INTEGER NOT NULL,
			delivered_at INTEGER
		)`); err != nil {
		return nil, fmt.Errorf("export role outbox: %w", err)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	for aud, t := range targets {
		if t.URL == "" {
			delete(targets, aud)
		}
	}
	return &Outbox{db: db, targets: targets, token: token, http: client, now: time.Now}, nil
}

func (o *Outbox) enqueue(tx *sql.Tx, e Event) error {
	if _, ok := o.targets[e.audience]; !ok {
		return nil
	}
	body, _ := json.Marshal(e)
	_, err := tx.Exec(`INSERT INTO export_role_outbox (audience, body, next_at) VALUES (?, ?, ?)`, e.audience, string(body), o.now().Unix())
	return err
}

// Run delivers, and sweeps lapsed grants through sweep, every interval.
func (o *Outbox) Run(ctx context.Context, every time.Duration, sweep func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if sweep != nil {
			sweep()
		}
		o.DeliverPending(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// DeliverPending sends what is due and returns how many were taken.
func (o *Outbox) DeliverPending(ctx context.Context) int {
	rows, err := o.db.Query(`SELECT id, audience, body, attempts FROM export_role_outbox
		WHERE delivered_at IS NULL AND next_at <= ? ORDER BY id LIMIT 50`, o.now().Unix())
	if err != nil {
		return 0
	}
	type item struct {
		id       int64
		aud      string
		body     string
		attempts int
	}
	var due []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.aud, &it.body, &it.attempts) == nil {
			due = append(due, it)
		}
	}
	rows.Close()
	n := 0
	for _, it := range due {
		if err := o.deliver(ctx, it.aud, it.body); err != nil {
			backoff := time.Duration(1<<min(it.attempts, 8)) * 30 * time.Second
			_, _ = o.db.Exec(`UPDATE export_role_outbox SET attempts = attempts + 1, next_at = ? WHERE id = ?`,
				o.now().Add(backoff).Unix(), it.id)
			log.Printf("exportrole: notice not delivered (%s, attempt %d): %v", it.aud, it.attempts+1, err)
			continue
		}
		_, _ = o.db.Exec(`UPDATE export_role_outbox SET delivered_at = ? WHERE id = ?`, o.now().Unix(), it.id)
		n++
	}
	return n
}

func (o *Outbox) deliver(ctx context.Context, audience, body string) error {
	t := o.targets[audience]
	if t.URL == "" || o.token == nil {
		return fmt.Errorf("no control plane for this audience")
	}
	tok, err := o.token(audience)
	if err != nil {
		return fmt.Errorf("events token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL+EventsPath, bytes.NewReader([]byte(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// Pending counts undelivered events (tests).
func (o *Outbox) Pending() int {
	var n int
	_ = o.db.QueryRow(`SELECT COUNT(*) FROM export_role_outbox WHERE delivered_at IS NULL`).Scan(&n)
	return n
}
