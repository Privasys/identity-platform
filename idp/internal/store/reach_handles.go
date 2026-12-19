// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"
)

// A reach handle is what a browser keeps, in place of a phone's push token,
// to ask for a sign-in by notification: privasys.id then notifies every phone
// of the identity it names. It is bound to one identity and one site's origin
// (the origin of the sign-in the wallet approved when it was made), so a
// handle taken from one site's storage rings nothing for another site. It is
// bound to the sign-in's client too: an origin alone may be privasys.id's own,
// which any client may state.
// Only its hash is kept.
//
// A browser handle is the second kind (plans/signin-push-first-visit.md): it
// is bound to an identity only, and kept in privasys.id's own unpartitioned
// storage in place of a phone's push token, for a site this browser has not
// signed in to yet. The kind is what the row says, never what a caller's
// prefix claims: each path resolves one kind and refuses the other.

// ReachHandlePrefix starts every handle, so the frame knows which path it is.
const ReachHandlePrefix = "prh1."

// BrowserHandlePrefix starts every browser handle.
const BrowserHandlePrefix = "prb1."

const (
	kindSite    = "site"
	kindBrowser = "browser"
)

// ReachHandleTTL is how long an unused handle lasts.
const ReachHandleTTL = 180 * 24 * time.Hour

func migrateReachHandles(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS reach_handles (
			handle_hash  TEXT PRIMARY KEY,
			user_id      TEXT NOT NULL REFERENCES users(user_id),
			client_id    TEXT NOT NULL,
			origin       TEXT NOT NULL,
			created_at   DATETIME NOT NULL,
			last_used_at DATETIME NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_reach_handles_user ON reach_handles(user_id)`)
	if err != nil {
		return err
	}
	if !hasColumn(db, "reach_handles", "kind") {
		_, err = db.Exec("ALTER TABLE reach_handles ADD COLUMN kind TEXT NOT NULL DEFAULT 'site'")
	}
	return err
}

// ReachHandleHash is the stored form of a handle: hex SHA-256 of its text.
func ReachHandleHash(handle string) string {
	h := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(h[:])
}

// MintReachHandle makes a handle for an identity, a client and a site's
// origin: 128 random bits, derived from nothing.
func (db *DB) MintReachHandle(userID, clientID, origin string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	handle := ReachHandlePrefix + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO reach_handles (handle_hash, user_id, client_id, origin, created_at, last_used_at, kind) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ReachHandleHash(handle), userID, clientID, origin, now, now, kindSite); err != nil {
		return "", err
	}
	return handle, nil
}

// MintBrowserHandle makes a browser handle for an identity: 128 random bits,
// derived from nothing, bound to no client and no origin.
func (db *DB) MintBrowserHandle(userID string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	handle := BrowserHandlePrefix + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO reach_handles (handle_hash, user_id, client_id, origin, created_at, last_used_at, kind) VALUES (?, ?, '', '', ?, ?, ?)`,
		ReachHandleHash(handle), userID, now, now, kindBrowser); err != nil {
		return "", err
	}
	return handle, nil
}

// resolve is the live row of a handle of one kind, marked used. A handle of
// the other kind, whatever its prefix, is unknown here.
func (db *DB) resolve(handle, prefix, kind string) (userID, clientID, origin string, ok bool) {
	if !strings.HasPrefix(handle, prefix) || len(handle) > 64 {
		return "", "", "", false
	}
	hash := ReachHandleHash(handle)
	now := time.Now().UTC()
	var last time.Time
	if db.QueryRow(`SELECT user_id, client_id, origin, last_used_at FROM reach_handles WHERE handle_hash = ? AND kind = ?`, hash, kind).Scan(&userID, &clientID, &origin, &last) != nil {
		return "", "", "", false
	}
	if now.Sub(last) > ReachHandleTTL {
		db.Exec(`DELETE FROM reach_handles WHERE handle_hash = ?`, hash)
		return "", "", "", false
	}
	db.Exec(`UPDATE reach_handles SET last_used_at = ? WHERE handle_hash = ?`, now, hash)
	return userID, clientID, origin, true
}

// ResolveReachHandle is the identity, client and origin a live handle names,
// and marks it used. ok is false for an unknown or lapsed handle.
func (db *DB) ResolveReachHandle(handle string) (userID, clientID, origin string, ok bool) {
	return db.resolve(handle, ReachHandlePrefix, kindSite)
}

// ResolveBrowserHandle is the identity a live browser handle names, and marks
// it used. ok is false for an unknown or lapsed handle, and for a site handle.
func (db *DB) ResolveBrowserHandle(handle string) (userID string, ok bool) {
	userID, _, _, ok = db.resolve(handle, BrowserHandlePrefix, kindBrowser)
	return userID, ok
}

// ForgetReachHandle deletes one handle; holding it is the authority.
func (db *DB) ForgetReachHandle(handle string) {
	db.Exec(`DELETE FROM reach_handles WHERE handle_hash = ? AND kind = ?`, ReachHandleHash(handle), kindSite)
}

// ForgetBrowserHandle deletes one browser handle; holding it is the authority.
func (db *DB) ForgetBrowserHandle(handle string) {
	db.Exec(`DELETE FROM reach_handles WHERE handle_hash = ? AND kind = ?`, ReachHandleHash(handle), kindBrowser)
}

// ReplacedBy says which of the values a browser already holds belong to
// userID: the other browser handles (which are then deleted) and the phone
// tokens registered to it. It returns values the caller sent, and no other.
func (db *DB) ReplacedBy(userID string, handles, tokens []string) (sameHandles, sameTokens []string) {
	for _, h := range handles {
		if !strings.HasPrefix(h, BrowserHandlePrefix) || len(h) > 64 {
			continue
		}
		hash := ReachHandleHash(h)
		var n int
		if db.QueryRow(`SELECT COUNT(*) FROM reach_handles WHERE handle_hash = ? AND kind = ? AND user_id = ?`, hash, kindBrowser, userID).Scan(&n) == nil && n == 1 {
			db.Exec(`DELETE FROM reach_handles WHERE handle_hash = ? AND kind = ? AND user_id = ?`, hash, kindBrowser, userID)
			sameHandles = append(sameHandles, h)
		}
	}
	for _, t := range tokens {
		var n int
		if t != "" && db.QueryRow(`SELECT COUNT(*) FROM push_tokens WHERE user_id = ? AND push_token = ?`, userID, t).Scan(&n) == nil && n > 0 {
			sameTokens = append(sameTokens, t)
		}
	}
	return sameHandles, sameTokens
}

// ForgetReachHandles deletes every handle of an identity, of both kinds.
func (db *DB) ForgetReachHandles(userID string) {
	db.Exec(`DELETE FROM reach_handles WHERE user_id = ?`, userID)
}

// SweepReachHandles deletes lapsed handles.
func (db *DB) SweepReachHandles() {
	db.Exec(`DELETE FROM reach_handles WHERE last_used_at < ?`, time.Now().UTC().Add(-ReachHandleTTL))
}
