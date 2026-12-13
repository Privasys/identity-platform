// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package holders keeps the F5 holder-key registry (design
// f5-verifier-proofs, section 4) and the queue of status indices to revoke
// at the verifier.
//
// A holder key is registered by its first accepted presentation: the KB-JWT,
// signed by the key for this sign-in's own nonce on this account's wallet
// session, is the proof of possession (Security, 2026-12-13). The key and its
// status entry come only from the issuer-signed credential. A thumbprint
// belongs to one account and one app, ever: a removed key stays as a
// tombstone and is never registered again.
package holders

import (
	"database/sql"
	"errors"
	"fmt"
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
		`CREATE TABLE IF NOT EXISTS f5_holder_keys (
			thumbprint  TEXT PRIMARY KEY,
			user_id     TEXT NOT NULL,
			client_id   TEXT NOT NULL,
			jwk         TEXT NOT NULL,
			status_uri  TEXT NOT NULL,
			status_idx  INTEGER NOT NULL,
			device_tag  TEXT NOT NULL,
			created_at  INTEGER NOT NULL,
			removed_at  INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS f5_holder_keys_user ON f5_holder_keys (user_id, client_id)`,
		`CREATE INDEX IF NOT EXISTS f5_holder_keys_device ON f5_holder_keys (user_id, device_tag)`,
		`CREATE TABLE IF NOT EXISTS f5_revocations (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			status_uri  TEXT NOT NULL,
			status_idx  INTEGER NOT NULL,
			queued_at   INTEGER NOT NULL,
			sent_at     INTEGER,
			attempts    INTEGER NOT NULL DEFAULT 0,
			last_error  TEXT NOT NULL DEFAULT '',
			UNIQUE (status_uri, status_idx)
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
	StatusURI  string
	StatusIdx  int64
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
// it is removed and its index queued for revocation in the same
// transaction. A key already live for (user, client) is accepted as is.
func (s *Store) Accept(k Key, replaces string) (registered bool, err error) {
	if k.Thumbprint == "" || k.UserID == "" || k.ClientID == "" || k.JWK == "" || k.StatusURI == "" || k.StatusIdx < 0 || k.DeviceTag == "" {
		return false, errors.New("holders: incomplete key")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var user, client, uri string
	var idx int64
	var removed sql.NullInt64
	err = tx.QueryRow(`SELECT user_id, client_id, status_uri, status_idx, removed_at FROM f5_holder_keys WHERE thumbprint = ?`, k.Thumbprint).
		Scan(&user, &client, &uri, &idx, &removed)
	switch {
	case err == nil:
		if user != k.UserID || client != k.ClientID {
			return false, ErrOtherAccount
		}
		if removed.Valid {
			return false, ErrRemoved
		}
		if uri != k.StatusURI || idx != k.StatusIdx {
			// One key, one credential: the same key cannot come back under
			// another status entry.
			return false, ErrOtherAccount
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
		if err := enqueueLive(tx, `thumbprint = ? AND user_id = ? AND client_id = ?`, replaces, k.UserID, k.ClientID); err != nil {
			return false, err
		}
		res, err := tx.Exec(`UPDATE f5_holder_keys SET removed_at = ? WHERE thumbprint = ? AND user_id = ? AND client_id = ? AND removed_at IS NULL`,
			now, replaces, k.UserID, k.ClientID)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, ErrReplaces
		}
	}
	if _, err := tx.Exec(`INSERT INTO f5_holder_keys (thumbprint, user_id, client_id, jwk, status_uri, status_idx, device_tag, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, k.Thumbprint, k.UserID, k.ClientID, k.JWK, k.StatusURI, k.StatusIdx, k.DeviceTag, now); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RemoveClient removes every live key of user for client (the app removed in
// the wallet) and queues their indices for revocation.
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
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := enqueueLive(tx, where, args...); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE f5_holder_keys SET removed_at = ? WHERE removed_at IS NULL AND `+where, append([]any{s.now().Unix()}, args...)...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), tx.Commit()
}

// enqueueLive queues the indices of the live keys matching where for
// revocation, before they are marked removed. An index is queued once.
func enqueueLive(tx *sql.Tx, where string, args ...any) error {
	_, err := tx.Exec(`INSERT OR IGNORE INTO f5_revocations (status_uri, status_idx, queued_at)
		SELECT status_uri, status_idx, strftime('%s','now') FROM f5_holder_keys WHERE removed_at IS NULL AND `+where, args...)
	return err
}

// Revocation is one queued index.
type Revocation struct {
	ID        int64
	StatusURI string
	StatusIdx int64
	Attempts  int
}

// Pending returns up to limit unsent revocations, oldest first.
func (s *Store) Pending(limit int) ([]Revocation, error) {
	rows, err := s.db.Query(`SELECT id, status_uri, status_idx, attempts FROM f5_revocations WHERE sent_at IS NULL ORDER BY id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Revocation
	for rows.Next() {
		var r Revocation
		if err := rows.Scan(&r.ID, &r.StatusURI, &r.StatusIdx, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Sent marks revocations acknowledged by the verifier.
func (s *Store) Sent(ids []int64) error {
	return s.mark(ids, `UPDATE f5_revocations SET sent_at = ?, last_error = '' WHERE id = ?`, s.now().Unix())
}

// Failed records a failed attempt; the revocations stay queued.
func (s *Store) Failed(ids []int64, why string) error {
	if len(why) > 200 {
		why = why[:200]
	}
	return s.mark(ids, `UPDATE f5_revocations SET attempts = attempts + 1, last_error = ? WHERE id = ?`, why)
}

// Abandon stops retrying revocations the verifier refused as malformed
// (400): sent_at 0 marks them given up, with the reason kept.
func (s *Store) Abandon(ids []int64, why string) error {
	if len(why) > 200 {
		why = why[:200]
	}
	return s.mark(ids, `UPDATE f5_revocations SET sent_at = 0, attempts = attempts + 1, last_error = ? WHERE id = ?`, why)
}

func (s *Store) mark(ids []int64, q string, v any) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		if _, err := tx.Exec(q, v, id); err != nil {
			return fmt.Errorf("holders: %w", err)
		}
	}
	return tx.Commit()
}
