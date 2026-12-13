// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// Attested Android holder keys.
//
// Android fixes a key's attestation challenge when the key is generated, and a
// WIA holder key outlives its WIA (48 hours). So privasys.id records a holder
// key whose chain passed the strict checks against a fresh enrolment
// challenge, per wallet identity, with that chain and that challenge. A later
// enrolment of the same key renews from the record: the stored chain is
// checked again in full, revocation included, against the challenge it was
// made for, and the handler has already checked a proof of possession over the
// new challenge. Only public material is stored.

// AttestedKey is one recorded holder key.
type AttestedKey struct {
	Chain     []string // leaf first, base64 DER, as the wallet sent it
	Challenge []byte   // the enrolment challenge the chain was made for
	CreatedAt time.Time
}

// MaxAttestedAge is how long a record renews WIAs before the key must be
// attested afresh (a new key, with a new challenge).
const MaxAttestedAge = 365 * 24 * time.Hour

// AttestedKeys records attested Android holder keys.
type AttestedKeys struct{ db *sql.DB }

// NewAttestedKeys creates the table if needed.
func NewAttestedKeys(db *sql.DB) (*AttestedKeys, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS wia_attested_keys (
		user_id     TEXT NOT NULL,
		spki_sha256 BLOB NOT NULL,
		chain       TEXT NOT NULL,
		challenge   BLOB NOT NULL,
		created_at  INTEGER NOT NULL,
		checked_at  INTEGER NOT NULL,
		PRIMARY KEY (user_id, spki_sha256)
	)`); err != nil {
		return nil, err
	}
	return &AttestedKeys{db: db}, nil
}

// SPKIHash is the SHA-256 of a key's SubjectPublicKeyInfo DER.
func SPKIHash(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

// Get returns the record of a key for a wallet identity, or nil.
func (k *AttestedKeys) Get(userID string, spki []byte) (*AttestedKey, error) {
	var chainJSON string
	var created int64
	var rec AttestedKey
	err := k.db.QueryRow(`SELECT chain, challenge, created_at FROM wia_attested_keys WHERE user_id = ? AND spki_sha256 = ?`,
		userID, spki).Scan(&chainJSON, &rec.Challenge, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(chainJSON), &rec.Chain); err != nil || len(rec.Chain) == 0 {
		return nil, errors.New("wia: a recorded chain does not parse")
	}
	rec.CreatedAt = time.Unix(created, 0)
	return &rec, nil
}

// Put records a key whose chain passed the strict checks, replacing an older
// record of the same key.
func (k *AttestedKeys) Put(userID string, spki []byte, rec AttestedKey, now time.Time) error {
	chainJSON, err := json.Marshal(rec.Chain)
	if err != nil {
		return err
	}
	_, err = k.db.Exec(`INSERT INTO wia_attested_keys (user_id, spki_sha256, chain, challenge, created_at, checked_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id, spki_sha256) DO UPDATE SET chain = excluded.chain, challenge = excluded.challenge,
			created_at = excluded.created_at, checked_at = excluded.checked_at`,
		userID, spki, string(chainJSON), rec.Challenge, now.Unix(), now.Unix())
	return err
}

// Checked notes that a renewal checked the record again.
func (k *AttestedKeys) Checked(userID string, spki []byte, now time.Time) error {
	_, err := k.db.Exec(`UPDATE wia_attested_keys SET checked_at = ? WHERE user_id = ? AND spki_sha256 = ?`,
		now.Unix(), userID, spki)
	return err
}

// sameLeaf reports whether two chains start with the same certificate.
func sameLeaf(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	da, errA := base64.StdEncoding.DecodeString(a[0])
	db, errB := base64.StdEncoding.DecodeString(b[0])
	return errA == nil && errB == nil && bytes.Equal(da, db)
}
