// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package spend

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// HoldSubjects stops consents being granted until release is called. A change
// of an app's subjects holds it from before it reads until it has committed
// (clients.Registry), so a grant takes its subject before the change and is
// moved by it, or after it.
func (s *Store) HoldSubjects() (release func()) {
	s.subjects.Lock()
	return s.subjects.Unlock
}

// MoveConsents gives the live consents of one app the subject subjectFor
// derives from the account on each row, in the caller's transaction, and
// returns how many it changed. Live is what GetBySubject takes as live: not
// withdrawn, its session neither revoked nor expired. Every other row stays as
// it is, since a new grant writes the subject again. Only the subject is
// written: the cap, the handle, its signature and the session are what the
// person agreed to. One row that cannot be moved fails the whole call.
func (s *Store) MoveConsents(tx *sql.Tx, appID string, subjectFor func(userID string) string) (int, error) {
	rows, err := tx.Query(`SELECT c.user_id, c.app_subject, s.expires_at
		FROM spend_consents c JOIN sessions s ON s.sid = c.sid
		WHERE c.app_id = ? AND c.revoked_at IS NULL AND s.revoked_at IS NULL
		ORDER BY c.user_id`, NormaliseAppID(appID))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type row struct{ user, subject string }
	var live []row
	now := time.Now()
	for rows.Next() {
		var r row
		var expires time.Time
		if err := rows.Scan(&r.user, &r.subject, &expires); err != nil {
			return 0, err
		}
		if !now.After(expires) {
			live = append(live, r)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	moved := 0
	for _, r := range live {
		subject := subjectFor(r.user)
		if subject == "" {
			return 0, errors.New("spend: no subject for a consent's account")
		}
		if subject == r.subject {
			continue
		}
		res, err := tx.Exec(`UPDATE spend_consents SET app_subject = ? WHERE user_id = ? AND app_id = ?`,
			subject, r.user, NormaliseAppID(appID))
		if err != nil {
			return 0, fmt.Errorf("spend: move a consent: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return 0, fmt.Errorf("spend: move a consent: %d rows, %v", n, err)
		}
		moved++
	}
	return moved, nil
}
