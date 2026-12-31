// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
)

// An app names a person by the subject of the client that stands for it, and
// a person's consent for an app to spend is found by that subject. So when
// the client standing for an app changes, or that client's subjects do, the
// live consents of that app are given the new subject in the same
// transaction: both change, or neither does. What the person agreed to, the
// app and the cap, is not touched.

// ConsentMover holds the consents keyed by an app's subject (spend.Store).
type ConsentMover interface {
	// HoldSubjects stops consents being written until release is called, so
	// none is written with a subject computed before a change.
	HoldSubjects() (release func())
	// MoveConsents gives an app's live consents the subject subjectFor
	// derives from their account, in tx, and counts those it changed.
	MoveConsents(tx *sql.Tx, appID string, subjectFor func(userID string) string) (int, error)
}

// SetConsentMover wires the consents, and how a subject is derived from an
// account and a sector (tokens.Issuer.SubjectFor).
func (reg *Registry) SetConsentMover(m ConsentMover, subjectFor func(userID, sector string) string) {
	reg.consents, reg.subjectFor = m, subjectFor
}

// ErrAppClaimedTwice refuses a change that leaves one of the client's apps
// claimed by another client too: the subject the app sees would depend on
// which of them answers first.
var ErrAppClaimedTwice = errors.New("an app of this client is claimed by another client")

// SectorOfApp is the sector string an app's subjects are derived with: that
// of the one client standing for it, the shared sector when none does. More
// than one is an error.
func (reg *Registry) SectorOfApp(appID string) (string, error) {
	id := NormaliseAppID(appID)
	if id == "" {
		return "", nil
	}
	owners, err := reg.clientsOfApp(id)
	switch {
	case err != nil:
		return "", err
	case len(owners) == 0:
		return "", nil
	case len(owners) > 1:
		return "", fmt.Errorf("%w (%s: %s)", ErrAppClaimedTwice, id, strings.Join(owners, ", "))
	}
	return reg.SectorOf(owners[0]), nil
}

// appClaim is one client standing for an app, and the sector string it gives.
type appClaim struct{ clientID, sector string }

// appClaims reads every app's claims, as tx sees them.
func appClaims(tx *sql.Tx) (map[string][]appClaim, error) {
	rows, err := tx.Query("SELECT client_id, sector, subject_root, app_ids FROM clients WHERE app_ids <> ''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]appClaim{}
	for rows.Next() {
		var clientID, sector, root, ids string
		if err := rows.Scan(&clientID, &sector, &root, &ids); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, id := range strings.Split(ids, ",") {
			if id = NormaliseAppID(id); id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out[id] = append(out[id], appClaim{clientID, subjectSector(sector, root)})
		}
	}
	return out, rows.Err()
}

func claims(list []appClaim, clientID string) bool {
	for _, c := range list {
		if c.clientID == clientID {
			return true
		}
	}
	return false
}

// changeSubjects makes one change to a client that can change what its apps
// call a person, and moves the consents of exactly the apps it does change.
// It is the only way the registry writes app_ids or sector on a client that
// exists. It returns how many consents moved.
func (reg *Registry) changeSubjects(clientID string, change func(tx *sql.Tx) error) (int, error) {
	if reg.consents != nil {
		defer reg.consents.HoldSubjects()()
	}
	tx, err := reg.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// A write first: from here this transaction is the only writer, so what
	// it reads below cannot change under it.
	res, err := tx.Exec("UPDATE clients SET client_name = client_name WHERE client_id = ?", clientID)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, errClientNotFound
	}
	before, err := appClaims(tx)
	if err != nil {
		return 0, err
	}
	if err := change(tx); err != nil {
		return 0, err
	}
	after, err := appClaims(tx)
	if err != nil {
		return 0, err
	}

	var apps []string
	for id, list := range before {
		if claims(list, clientID) {
			apps = append(apps, id)
		}
	}
	for id, list := range after {
		if claims(list, clientID) && !claims(before[id], clientID) {
			apps = append(apps, id)
		}
	}
	sort.Strings(apps)
	moved, changed := 0, 0
	for _, id := range apps {
		if len(after[id]) > 1 {
			return 0, fmt.Errorf("%w (%s)", ErrAppClaimedTwice, id)
		}
		sector := "" // no client stands for it: the account itself
		if len(after[id]) == 1 {
			sector = after[id][0].sector
		}
		// Claimed twice before: which subject was used is not known, so its
		// consents are always written again.
		was := ""
		if len(before[id]) > 0 {
			was = before[id][0].sector
		}
		if len(before[id]) <= 1 && was == sector {
			continue
		}
		changed++
		if reg.consents == nil {
			continue
		}
		n, err := reg.consents.MoveConsents(tx, id, func(userID string) string { return reg.subjectFor(userID, sector) })
		if err != nil {
			return 0, fmt.Errorf("move the consents of app %s: %w", id, err)
		}
		moved += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if changed > 0 {
		log.Printf("clients: %s: the subjects of %d app(s) changed, %d consent(s) moved with them", clientID, changed, moved)
	}
	return moved, nil
}
