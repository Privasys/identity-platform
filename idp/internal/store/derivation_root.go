// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"database/sql"
	"fmt"
)

// The check value of the derivation root (tokens.UseDerivationRoot): one row,
// written once. It says which root this database's subjects were derived
// from, so a start with another root, or with none, is refused.

// DerivationRootCheck returns the recorded check value, or ok=false when none
// was ever recorded.
func (db *DB) DerivationRootCheck() (check string, ok bool, err error) {
	err = db.QueryRow(`SELECT check_value FROM derivation_root WHERE id = 1`).Scan(&check)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read derivation root check: %w", err)
	}
	return check, true, nil
}

// RecordDerivationRootCheck records the check value. It never replaces one:
// with a value already recorded it fails.
func (db *DB) RecordDerivationRootCheck(check string) error {
	if check == "" {
		return fmt.Errorf("record derivation root check: empty")
	}
	if _, err := db.Exec(`INSERT INTO derivation_root (id, check_value) VALUES (1, ?)`, check); err != nil {
		return fmt.Errorf("record derivation root check: %w", err)
	}
	return nil
}

// SubjectRootCheck returns the subject root's recorded check value, or
// ok=false when none was ever recorded.
func (db *DB) SubjectRootCheck() (check string, ok bool, err error) {
	err = db.QueryRow(`SELECT check_value FROM subject_root WHERE id = 1`).Scan(&check)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read subject root check: %w", err)
	}
	return check, true, nil
}

// RecordSubjectRootCheck records the subject root's check value. It never
// replaces one.
func (db *DB) RecordSubjectRootCheck(check string) error {
	if check == "" {
		return fmt.Errorf("record subject root check: empty")
	}
	if _, err := db.Exec(`INSERT INTO subject_root (id, check_value) VALUES (1, ?)`, check); err != nil {
		return fmt.Errorf("record subject root check: %w", err)
	}
	return nil
}
