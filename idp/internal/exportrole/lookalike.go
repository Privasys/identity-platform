// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package exportrole

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/Privasys/idp/internal/accountfp"
)

// TeamMembers lists the accounts holding a role of this app (a team tier, the
// approver, the key owner, the export role).
//
// The LIKE pattern is safe for the reason onTeam's is: checkShape runs first.
func (s *Store) TeamMembers(audience, appID string) ([]string, error) {
	if err := checkShape(audience, appID); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT DISTINCT user_id FROM roles WHERE role LIKE ?`, audience+":app:"+appID+":%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			out = append(out, u)
		}
	}
	return out, rows.Err()
}

// OnTeam reports whether userID holds a role of this app.
func (s *Store) OnTeam(audience, appID, userID string) bool {
	return checkShape(audience, appID) == nil && (s.onTeam(s.db, audience, appID, userID) || s.isHolder(s.db, audience, appID, userID))
}

// Lookalike reports whether another member of the app's team could pass for
// grantee on a card: the same name once normalised (NormalName), or the same
// first or last 8 characters of the fingerprint the card shows. It only adds
// caution (the wallet warns); it never decides anything.
func (s *Store) Lookalike(fp *accountfp.Fingerprinter, audience, appID, grantee string) bool {
	members, err := s.TeamMembers(audience, appID)
	if err != nil {
		return false
	}
	scope := accountfp.AppTeam(audience, appID)
	g := fp.Of(scope, grantee)
	gName := NormalName(DisplayName(s.db, grantee, accountfp.Short(g)))
	for _, m := range members {
		if m == grantee {
			continue
		}
		f := fp.Of(scope, m)
		if f[:8] == g[:8] || f[len(f)-8:] == g[len(g)-8:] {
			return true
		}
		if n := NormalName(DisplayName(s.db, m, accountfp.Short(f))); n != "" && n == gName {
			return true
		}
	}
	return false
}

var fold = cases.Fold()

// NormalName is a name as compared for lookalikes: NFC, case-folded, with
// format characters (zero-width, direction marks), other invisible characters
// and every space removed.
func NormalName(name string) string {
	name = fold.String(norm.NFC.String(name))
	var b strings.Builder
	for _, r := range name {
		if unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || unicode.Is(unicode.Cc, r) || !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
