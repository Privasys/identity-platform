// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package holders keeps the F5 holder-key registry (design
// f5-verifier-proofs, sections 4 and 7): for each account, the holder keys
// it presents with, each for one app and from one device.
//
// A holder key is registered by its first accepted presentation: the KB-JWT,
// signed by the key for this sign-in's own nonce on this account's wallet
// session, is the proof of possession (Security, 2026-12-13). The key comes
// only from the issuer-signed credential. A thumbprint belongs to one account
// and one app, ever: a removed key stays as a tombstone and is never
// registered again.
//
// Removing a key is the revocation of its credentials: every presentation is
// accepted only under a live key, and the verifier is not involved.
package holders

import (
	"database/sql"
	"errors"
	"time"
)

// Store is the registry.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// New creates the tables if needed.
func New(db *sql.DB) (*Store, error) {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS holder_keys (
			thumbprint  TEXT PRIMARY KEY,
			user_id     TEXT NOT NULL,
			client_id   TEXT NOT NULL,
			jwk         TEXT NOT NULL,
			device_tag  TEXT NOT NULL,
			created_at  INTEGER NOT NULL,
			removed_at  INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS holder_keys_user ON holder_keys (user_id, client_id)`,
		`CREATE INDEX IF NOT EXISTS holder_keys_device ON holder_keys (user_id, device_tag)`,
		// The audit of admin deregistrations: only ever added to.
		`CREATE TABLE IF NOT EXISTS holder_key_deregistrations (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			at         INTEGER NOT NULL,
			admin      TEXT NOT NULL,
			user_id    TEXT NOT NULL,
			client_id  TEXT NOT NULL,
			reason     TEXT NOT NULL,
			address    TEXT NOT NULL,
			removed    INTEGER NOT NULL
		)`,
	} {
		if _, err := db.Exec(q); err != nil {
			return nil, err
		}
	}
	return &Store{db: db, now: time.Now}, nil
}

// Key is one registered holder key.
type Key struct {
	Thumbprint string
	UserID     string
	ClientID   string
	JWK        string
	DeviceTag  string
}

// Refusals.
var (
	ErrOtherAccount = errors.New("holders: the key is registered to another account or app")
	ErrRemoved      = errors.New("holders: the key was removed and cannot be registered again")
	ErrReplaces     = errors.New("holders: the key to replace is not this account's live key for this app")
)

// Accept checks a presented key against the registry for (user, client) and
// registers it on first use. replaces, if not empty, is the thumbprint of
// this account's live key for this client that the new key takes over from:
// it is removed in the same transaction. A key already live for (user,
// client) is accepted as is.
func (s *Store) Accept(k Key, replaces string) (registered bool, err error) {
	if k.Thumbprint == "" || k.UserID == "" || k.ClientID == "" || k.JWK == "" || k.DeviceTag == "" {
		return false, errors.New("holders: incomplete key")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var user, client string
	var removed sql.NullInt64
	err = tx.QueryRow(`SELECT user_id, client_id, removed_at FROM holder_keys WHERE thumbprint = ?`, k.Thumbprint).
		Scan(&user, &client, &removed)
	switch {
	case err == nil:
		if user != k.UserID || client != k.ClientID {
			return false, ErrOtherAccount
		}
		if removed.Valid {
			return false, ErrRemoved
		}
		if replaces != "" {
			return false, ErrReplaces
		}
		return false, tx.Commit()
	case errors.Is(err, sql.ErrNoRows):
	default:
		return false, err
	}
	now := s.now().Unix()
	if replaces != "" {
		if replaces == k.Thumbprint {
			return false, ErrReplaces
		}
		res, err := tx.Exec(`UPDATE holder_keys SET removed_at = ? WHERE thumbprint = ? AND user_id = ? AND client_id = ? AND removed_at IS NULL`,
			now, replaces, k.UserID, k.ClientID)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, ErrReplaces
		}
	}
	if _, err := tx.Exec(`INSERT INTO holder_keys (thumbprint, user_id, client_id, jwk, device_tag, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, k.Thumbprint, k.UserID, k.ClientID, k.JWK, k.DeviceTag, now); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RemoveClient removes every live key of user for client (the app removed in
// the wallet).
func (s *Store) RemoveClient(userID, clientID string) (int, error) {
	return s.remove(`user_id = ? AND client_id = ?`, userID, clientID)
}

// RemoveDevice removes every live key this account registered from the
// device (the device removed in Settings).
func (s *Store) RemoveDevice(userID, deviceTag string) (int, error) {
	if deviceTag == "" {
		return 0, nil
	}
	return s.remove(`user_id = ? AND device_tag = ?`, userID, deviceTag)
}

// RemoveUser removes every live key of the account.
func (s *Store) RemoveUser(userID string) (int, error) {
	return s.remove(`user_id = ?`, userID)
}

func (s *Store) remove(where string, args ...any) (int, error) {
	res, err := s.db.Exec(`UPDATE holder_keys SET removed_at = ? WHERE removed_at IS NULL AND `+where, append([]any{s.now().Unix()}, args...)...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Deregistration is one admin removal of an account's holder keys (the fraud
// path, design f5-verifier-proofs section 7), as the audit keeps it.
type Deregistration struct {
	Admin    string // the platform admin's account
	UserID   string // the account whose keys were removed
	ClientID string // the one app, or "" for every app
	Reason   string
	Address  string // where the request came from
	Removed  int
}

// Deregister removes the account's live keys, for one app or for every app,
// and records it in the audit in the same transaction. The audit is only
// ever added to: nothing in privasys.id updates or deletes its rows.
func (s *Store) Deregister(d Deregistration) (int, error) {
	if d.Admin == "" || d.UserID == "" || d.Reason == "" {
		return 0, errors.New("holders: incomplete deregistration")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	where, args := `user_id = ?`, []any{d.UserID}
	if d.ClientID != "" {
		where, args = `user_id = ? AND client_id = ?`, []any{d.UserID, d.ClientID}
	}
	res, err := tx.Exec(`UPDATE holder_keys SET removed_at = ? WHERE removed_at IS NULL AND `+where, append([]any{now}, args...)...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := tx.Exec(`INSERT INTO holder_key_deregistrations (at, admin, user_id, client_id, reason, address, removed)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, now, d.Admin, d.UserID, d.ClientID, d.Reason, d.Address, n); err != nil {
		return 0, err
	}
	return int(n), tx.Commit()
}

// Live counts the account's live keys, for one app or for every app.
func (s *Store) Live(userID, clientID string) (int, error) {
	q, args := `SELECT count(*) FROM holder_keys WHERE removed_at IS NULL AND user_id = ?`, []any{userID}
	if clientID != "" {
		q, args = q+` AND client_id = ?`, append(args, clientID)
	}
	var n int
	err := s.db.QueryRow(q, args...).Scan(&n)
	return n, err
}
