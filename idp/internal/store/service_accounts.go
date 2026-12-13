// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// ServiceAccount is a machine user. Its id is also a user id: roles hang on it.
type ServiceAccount struct {
	ID        string
	Name      string
	KeyID     string
	PublicKey string
	// The key before this one is accepted until PrevUntil.
	PrevKeyID     string
	PrevPublicKey string
	PrevUntil     time.Time
	// Audiences is what the account may ask a token for.
	Audiences []string
	// LongLived marks the one kind of account whose attestation-server tokens
	// are long-lived: a static verifier bearer. Every other account's tokens
	// last as long as any other access token. Only an operator sets it.
	LongLived bool
	CreatedAt time.Time
}

// KeyFor is the public key with this id, if the account accepts it at now.
func (a *ServiceAccount) KeyFor(keyID string, now time.Time) (publicKey string, ok bool) {
	switch {
	case keyID == "":
		return "", false
	case keyID == a.KeyID:
		return a.PublicKey, true
	case keyID == a.PrevKeyID && now.Before(a.PrevUntil):
		return a.PrevPublicKey, true
	}
	return "", false
}

var (
	ErrServiceAccountUnknown = errors.New("unknown service account")
	ErrServiceAccountKeyUsed = errors.New("an account has this key already")
	ErrServiceAccountManager = errors.New("the account has a manager or admin role")
)

func migrateServiceAccounts(db *sql.DB) error {
	if err := migrateServiceAccountAudiences(db); err != nil {
		return err
	}
	if hasColumn(db, "service_accounts", "long_lived") {
		return nil
	}
	// No account is long-lived until an operator marks it.
	_, err := db.Exec(`ALTER TABLE service_accounts ADD COLUMN long_lived INTEGER NOT NULL DEFAULT 0`)
	return err
}

func migrateServiceAccountAudiences(db *sql.DB) error {
	if hasColumn(db, "service_accounts", "audiences") {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`ALTER TABLE service_accounts ADD COLUMN prev_key_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE service_accounts ADD COLUMN prev_public_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE service_accounts ADD COLUMN prev_until INTEGER NOT NULL DEFAULT 0`, // unix seconds
		`ALTER TABLE service_accounts ADD COLUMN audiences TEXT NOT NULL DEFAULT '[]'`,
		// What the accounts from before the list ask for. Each is narrowed to
		// its own with POST /admin/service-accounts/{id}/audiences.
		`UPDATE service_accounts SET audiences = '["attestation-server","privasys-platform","privasys-platform-test"]'`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

func serviceAccounts(q queryer) ([]*ServiceAccount, error) {
	rows, err := q.Query(`SELECT account_id, display_name, key_id, public_key, prev_key_id, prev_public_key, prev_until, audiences, long_lived, created_at
		FROM service_accounts ORDER BY created_at, account_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ServiceAccount{}
	for rows.Next() {
		var a ServiceAccount
		var until int64
		var audiences string
		if err := rows.Scan(&a.ID, &a.Name, &a.KeyID, &a.PublicKey, &a.PrevKeyID, &a.PrevPublicKey, &until, &audiences, &a.LongLived, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.PrevUntil = time.Unix(until, 0).UTC()
		if err := json.Unmarshal([]byte(audiences), &a.Audiences); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// ServiceAccounts lists every account.
func (db *DB) ServiceAccounts() ([]*ServiceAccount, error) { return serviceAccounts(db) }

// ServiceAccountByID returns one account or ErrServiceAccountUnknown.
func (db *DB) ServiceAccountByID(id string) (*ServiceAccount, error) {
	return serviceAccountIn(db, id)
}

func serviceAccountIn(q queryer, id string) (*ServiceAccount, error) {
	all, err := serviceAccounts(q)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(a *ServiceAccount) bool { return a.ID == id })
	if i < 0 {
		return nil, ErrServiceAccountUnknown
	}
	return all[i], nil
}

// keyFree refuses a key that any account has now or had before this one.
func keyFree(tx *sql.Tx, publicKey string) error {
	all, err := serviceAccounts(tx)
	if err != nil {
		return err
	}
	for _, a := range all {
		if a.PublicKey == publicKey || a.PrevPublicKey == publicKey {
			return ErrServiceAccountKeyUsed
		}
	}
	return nil
}

// AddServiceAccount stores a new account. The public key is in the one form
// serviceaccount.ParseKey writes.
func (db *DB) AddServiceAccount(id, name, keyID, publicKey string, audiences []string) error {
	if ReservedAccountID(id) {
		return ErrReservedAccountID
	}
	list, err := json.Marshal(audiences)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := keyFree(tx, publicKey); err != nil {
		return err
	}
	// The users row is what its roles refer to.
	if _, err := tx.Exec(`INSERT INTO users (user_id) VALUES (?)`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO service_accounts (account_id, display_name, public_key, key_id, audiences) VALUES (?, ?, ?, ?, ?)`,
		id, name, publicKey, keyID, string(list)); err != nil {
		return err
	}
	return tx.Commit()
}

// SetServiceAccountKey gives an account a new key. The one it had is accepted
// until prevUntil; a zero time ends it at once. What it had before that is gone.
// It returns the id of the key the account has then. With the key it has already and a zero time, only the previous one ends.
func (db *DB) SetServiceAccountKey(id, keyID, publicKey string, prevUntil time.Time) (string, error) {
	tx, err := db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	a, err := serviceAccountIn(tx, id)
	if err != nil {
		return "", err
	}
	if publicKey == a.PublicKey && prevUntil.IsZero() {
		keyID = a.KeyID // an account from before key ids were derived keeps its own
	} else if err := keyFree(tx, publicKey); err != nil {
		return "", err
	}
	prevID, prevKey, until := a.KeyID, a.PublicKey, prevUntil.Unix()
	if prevUntil.IsZero() {
		prevID, prevKey, until = "", "", 0
	}
	if _, err := tx.Exec(`UPDATE service_accounts SET key_id = ?, public_key = ?, prev_key_id = ?, prev_public_key = ?, prev_until = ? WHERE account_id = ?`,
		keyID, publicKey, prevID, prevKey, until, id); err != nil {
		return "", err
	}
	return keyID, tx.Commit()
}

// SetServiceAccountAudiences replaces what an account may ask a token for.
func (db *DB) SetServiceAccountAudiences(id string, audiences []string) error {
	list, err := json.Marshal(audiences)
	if err != nil {
		return err
	}
	res, err := db.Exec(`UPDATE service_accounts SET audiences = ? WHERE account_id = ?`, string(list), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrServiceAccountUnknown
	}
	return nil
}

// SetServiceAccountLongLived marks an account's attestation-server tokens
// long-lived, or ends that.
func (db *DB) SetServiceAccountLongLived(id string, longLived bool) error {
	res, err := db.Exec(`UPDATE service_accounts SET long_lived = ? WHERE account_id = ?`, longLived, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrServiceAccountUnknown
	}
	return nil
}

// DeleteServiceAccount removes an account with its key, its roles and whatever
// else its id has. One with a manager or admin role only when withManager says
// so.
func (db *DB) DeleteServiceAccount(id string, withManager bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := serviceAccountIn(tx, id); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT role FROM roles WHERE user_id = ?`, id)
	if err != nil {
		return err
	}
	strong := false
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			rows.Close()
			return err
		}
		strong = strong || strings.HasSuffix(role, ":manager") || strings.HasSuffix(role, ":admin")
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if strong && !withManager {
		return ErrServiceAccountManager
	}
	if _, err := tx.Exec(`DELETE FROM service_accounts WHERE account_id = ?`, id); err != nil {
		return err
	}
	if err := deleteUserDataIn(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}
