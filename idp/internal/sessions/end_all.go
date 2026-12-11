// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"fmt"
	"log"
	"slices"
	"strings"
	"time"
)

// EndAllReport is what EndSignInsBefore ended, or would end. Counts are by
// client and name nobody.
type EndAllReport struct {
	Applied       bool           `json:"applied"`
	Before        time.Time      `json:"before"`
	Kept          []string       `json:"kept"`
	Ended         map[string]int `json:"ended"`
	RefreshTokens map[string]int `json:"refresh_tokens"`
	Approvals     int            `json:"approvals"`
	// Remaining is the live sessions older than Before that are left.
	Remaining map[string]int `json:"remaining"`
}

// notASignIn reports whether a session row stands for something a person made
// on purpose, and not for a sign-in in a page: an API key, a key for one app, a
// spending consent.
func notASignIn(clientID string) bool {
	return clientID == APIKeyClientID || clientID == AppKeyClientID || strings.HasPrefix(clientID, "spend:")
}

// EndSignInsBefore ends every sign-in made before a moment, as the person's own
// sign-out would: the session goes to the list of ended ones (GET
// /sessions/revoked) and its refresh tokens, stored approvals and frame keys
// are deleted. So are refresh tokens that have no live session any more. Keys
// and spending consents stay, and so does everything of the clients in keep.
// Without apply it only counts. It is all or nothing.
func (s *Store) EndSignInsBefore(before time.Time, keep []string, apply bool) (*EndAllReport, error) {
	now := time.Now().UTC()
	if before.IsZero() || before.After(now) {
		return nil, fmt.Errorf("the moment must be in the past")
	}
	rep := &EndAllReport{
		Applied: apply, Before: before.UTC(), Kept: append([]string{}, keep...),
		Ended: map[string]int{}, RefreshTokens: map[string]int{}, Remaining: map[string]int{},
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, k := range keep {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM clients WHERE client_id = ?`, k).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("unknown client %q", k)
		}
	}

	type live struct {
		sid, client string
		created     time.Time
	}
	liveSessions := func() (out []live, err error) {
		rows, err := tx.Query(`SELECT sid, client_id, created_at, expires_at FROM sessions WHERE revoked_at IS NULL`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var l live
			var expires time.Time
			if err := rows.Scan(&l.sid, &l.client, &l.created, &expires); err != nil {
				return nil, err
			}
			if expires.After(now) {
				out = append(out, l)
			}
		}
		return out, rows.Err()
	}
	all, err := liveSessions()
	if err != nil {
		return nil, err
	}
	stays := map[string]bool{}
	for _, l := range all {
		if !l.created.Before(before) || notASignIn(l.client) || slices.Contains(keep, l.client) {
			stays[l.sid] = true
			continue
		}
		rep.Ended[l.client]++
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM session_encauth WHERE sid = ?`, l.sid).Scan(&n); err != nil {
			return nil, err
		}
		// One approval makes a version 1 voucher and, for a wire v3 enclave,
		// a version 2 one beside it: only version 1 is counted.
		rep.Approvals += n
		if _, err := tx.Exec(`UPDATE sessions SET revoked_at = ?, encauth_blob = NULL WHERE sid = ?`, now, l.sid); err != nil {
			return nil, err
		}
		for _, q := range []string{
			`DELETE FROM session_encauth WHERE sid = ?`,
			`DELETE FROM session_encauth_v2 WHERE sid = ?`,
			`DELETE FROM session_frame_keys WHERE sid = ?`,
		} {
			if _, err := tx.Exec(q, l.sid); err != nil {
				return nil, err
			}
		}
	}

	rows, err := tx.Query(`SELECT token_hash, client_id, sid, created_at FROM refresh_tokens`)
	if err != nil {
		return nil, err
	}
	var spent []string
	for rows.Next() {
		var hash, client, sid string
		var created time.Time
		if err := rows.Scan(&hash, &client, &sid, &created); err != nil {
			rows.Close()
			return nil, err
		}
		// A token without a session id is judged by its own age.
		if stays[sid] || slices.Contains(keep, client) || sid == "" && !created.Before(before) {
			continue
		}
		rep.RefreshTokens[client]++
		spent = append(spent, hash)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, hash := range spent {
		if _, err := tx.Exec(`DELETE FROM refresh_tokens WHERE token_hash = ?`, hash); err != nil {
			return nil, err
		}
	}

	left, err := liveSessions()
	if err != nil {
		return nil, err
	}
	for _, l := range left {
		if l.created.Before(before) {
			kind := l.client
			if strings.HasPrefix(kind, "spend:") {
				kind = "spend"
			}
			rep.Remaining[kind]++
		}
	}
	if !apply {
		return rep, nil // the rollback undoes the count's work
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	log.Printf("sessions: ended every sign-in before %s, kept %v: ended %v, refresh tokens %v, approvals %d, remaining %v",
		rep.Before.Format(time.RFC3339), rep.Kept, rep.Ended, rep.RefreshTokens, rep.Approvals, rep.Remaining)
	return rep, nil
}
