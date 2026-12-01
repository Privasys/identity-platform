// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Holder records: the mailbox through which a pinned wallet holder's record
// reaches the caller that puts it on the vaults (plan wallet-signed-authority
// §5 item 1, step 3). One row per account and holder_id. Each statement is
// signed by the holder's root or one of their phones, and a vault checks every
// signature; this store can withhold a statement but cannot forge one. The
// statements name the holder's phones by their public keys, nothing about the
// person.

// HolderStatement is one statement as the wallet sends it.
type HolderStatement struct {
	Text      string `json:"text"`
	Signature string `json:"signature"`
}

// MaxHolderStatements bounds the statements kept per account and holder: the
// vault keeps 512 phone additions and 16 statements per phone, plus the
// root's and the removals.
const MaxHolderStatements = 1024

// ErrHolderRecordFull is returned when a merge would keep more than MaxHolderStatements.
var ErrHolderRecordFull = errors.New("the holder record is full")

func migrateHolderRecords(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS holder_records (
			user_id    TEXT NOT NULL REFERENCES users(user_id),
			holder_id  TEXT NOT NULL,
			statements TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (user_id, holder_id)
		)`)
	return err
}

// MergeHolderStatements adds statements to an account's copy of a holder's
// record: those it does not hold yet, in the order given, after those it
// holds. Returns the record as stored.
func (db *DB) MergeHolderStatements(userID, holderID string, add []HolderStatement) ([]HolderStatement, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var raw string
	held := []HolderStatement{}
	switch err := tx.QueryRow(`SELECT statements FROM holder_records WHERE user_id = ? AND holder_id = ?`, userID, holderID).Scan(&raw); {
	case err == sql.ErrNoRows:
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal([]byte(raw), &held); err != nil {
			return nil, err
		}
	}
	known := make(map[string]bool, len(held)+len(add))
	for _, s := range held {
		known[s.Text] = true
	}
	added := false
	for _, s := range add {
		if known[s.Text] {
			continue
		}
		known[s.Text] = true
		held = append(held, s)
		added = true
	}
	if len(held) > MaxHolderStatements {
		return nil, ErrHolderRecordFull
	}
	if !added {
		return held, nil
	}
	out, err := json.Marshal(held)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`
		INSERT INTO holder_records (user_id, holder_id, statements, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(user_id, holder_id) DO UPDATE SET statements = excluded.statements, updated_at = CURRENT_TIMESTAMP`,
		userID, holderID, string(out)); err != nil {
		return nil, err
	}
	return held, tx.Commit()
}

// HolderStatements returns an account's copy of a holder's record, nil when none.
func (db *DB) HolderStatements(userID, holderID string) ([]HolderStatement, error) {
	var raw string
	err := db.QueryRow(`SELECT statements FROM holder_records WHERE user_id = ? AND holder_id = ?`, userID, holderID).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []HolderStatement
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}
