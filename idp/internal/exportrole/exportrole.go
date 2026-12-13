// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package exportrole keeps the per-app export role: who may export an app's
// storage key besides its owner.
//
// An exportable key's policy names `<audience>:app:<app id>:exporter` as a
// role principal; the vaults let anyone whose token carries it export, each
// with their own passkey step-up. This package decides who carries it:
//
//   - The key's owner (the control plane syncs `<audience>:app:<id>:key-owner`,
//     one holder per app) and any current holder may grant it, each only with
//     their own Wallet card (fido2 role_grant.go completes a grant here).
//   - The owner removes anyone; a holder removes themselves and the holders
//     they granted. The owner's own export is the policy's Owner principal,
//     which no route here names.
//   - Every grant, removal, decline and expiry is kept in a chain the owner
//     reads, and sent to the platform's control plane, which emails the
//     owner (outbox.go).
//
// The audience is the platform's: a person's platform token names it, and
// every vault constellation uses its platform's audience for its roles.
package exportrole

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/accountfp"
	"github.com/Privasys/idp/internal/store"
)

const (
	// KeyOwnerTier is the role the control plane syncs for an app key's single
	// owner (apps.owner_sub), not for co-owners.
	KeyOwnerTier = "key-owner"
	// ExporterTier is the export role itself.
	ExporterTier = "exporter"
	// GrantWindow is how long a started grant waits for its card.
	GrantWindow = 5 * time.Minute
	// OperatorActor names an operator's removal with the admin token.
	OperatorActor = "operator"
)

var (
	appIDShape    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	audienceShape = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	exporterRole  = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*):app:([0-9a-f]{32}):exporter$`)
)

// Errors the routes map to answers.
var (
	ErrBadRequest = errors.New("bad request")
	ErrForbidden  = errors.New("not allowed")
	ErrNotFound   = errors.New("not found")
	ErrConflict   = errors.New("conflict")
	// ErrAnswered: the grant was already answered.
	ErrAnswered = errors.New("the grant was already answered")
	// ErrExpired: the grant lapsed before its card answered.
	ErrExpired = errors.New("the grant has expired")
)

// Role is `<audience>:app:<app id>:<tier>`.
func Role(audience, appID, tier string) string {
	return audience + ":app:" + appID + ":" + tier
}

// IsExporterRole reports whether role is an export role, and for which
// audience and app.
func IsExporterRole(role string) (audience, appID string, ok bool) {
	m := exporterRole.FindStringSubmatch(role)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// Holder is one current holder of an app's export role.
type Holder struct {
	UserID    string `json:"user_id"`
	GrantedBy string `json:"granted_by"`
	GrantedAt int64  `json:"granted_at"`
}

// Event is one line of the chain, and what the control plane is sent.
type Event struct {
	AppID      string `json:"app_id"`
	Event      string `json:"event"` // granted | removed | declined | expired
	GranteeSub string `json:"grantee_sub"`
	ActorSub   string `json:"actor_sub"`
	GrantID    string `json:"grant_id"`
	At         int64  `json:"at"`
	audience   string
}

// Grant is a started grant.
type Grant struct {
	ID        string `json:"grant"`
	Audience  string `json:"-"`
	AppID     string `json:"app_id"`
	AppName   string `json:"app_name,omitempty"`
	Grantee   string `json:"grantee"`
	Granter   string `json:"-"`
	Status    string `json:"status"` // pending | granted | declined | expired
	ExpiresAt int64  `json:"expires_at"`
}

// Store keeps holders, the chain and started grants.
type Store struct {
	db  *store.DB
	out *Outbox
	now func() time.Time
}

// New creates the tables if needed. out may be nil (tests).
func New(db *store.DB, out *Outbox) (*Store, error) {
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS export_role_holders (
			audience   TEXT NOT NULL,
			app_id     TEXT NOT NULL,
			user_id    TEXT NOT NULL,
			granted_by TEXT NOT NULL,
			granted_at INTEGER NOT NULL,
			PRIMARY KEY (audience, app_id, user_id)
		);
		CREATE TABLE IF NOT EXISTS export_role_chain (
			id       INTEGER PRIMARY KEY AUTOINCREMENT,
			audience TEXT NOT NULL,
			app_id   TEXT NOT NULL,
			event    TEXT NOT NULL,
			grantee  TEXT NOT NULL,
			actor    TEXT NOT NULL,
			grant_id TEXT NOT NULL DEFAULT '',
			at       INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_export_role_chain_app ON export_role_chain(audience, app_id);
		CREATE TABLE IF NOT EXISTS export_role_grants (
			id         TEXT PRIMARY KEY,
			audience   TEXT NOT NULL,
			app_id     TEXT NOT NULL,
			app_name   TEXT NOT NULL DEFAULT '',
			grantee    TEXT NOT NULL,
			granter    TEXT NOT NULL,
			status     TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		);`); err != nil {
		return nil, fmt.Errorf("export role tables: %w", err)
	}
	return &Store{db: db, out: out, now: time.Now}, nil
}

func (s *Store) hasRole(q interface {
	QueryRow(string, ...any) *sql.Row
}, userID, role string) bool {
	var n int
	_ = q.QueryRow(`SELECT COUNT(*) FROM roles WHERE user_id = ? AND role = ?`, userID, role).Scan(&n)
	return n > 0
}

// isKeyOwner: the app key's owner, as the control plane names it.
func (s *Store) isKeyOwner(q interface {
	QueryRow(string, ...any) *sql.Row
}, audience, appID, userID string) bool {
	return s.hasRole(q, userID, Role(audience, appID, KeyOwnerTier))
}

func (s *Store) isHolder(q interface {
	QueryRow(string, ...any) *sql.Row
}, audience, appID, userID string) bool {
	return s.hasRole(q, userID, Role(audience, appID, ExporterTier))
}

// onTeam: the person holds some role of this app (a team tier, the approver,
// the key owner), so a grant never reaches someone outside the app.
//
// The LIKE pattern is built from the audience and the app id. It is safe only
// because checkShape runs first on every path that reaches here and neither
// shape admits % or _: keep those checks in front of it.
func (s *Store) onTeam(q interface {
	QueryRow(string, ...any) *sql.Row
}, audience, appID, userID string) bool {
	var n int
	_ = q.QueryRow(`SELECT COUNT(*) FROM roles WHERE user_id = ? AND role LIKE ? AND role NOT LIKE ?`,
		userID, audience+":app:"+appID+":%", "%:"+ExporterTier).Scan(&n)
	return n > 0
}

func checkShape(audience, appID string) error {
	if !audienceShape.MatchString(audience) || !appIDShape.MatchString(appID) {
		return ErrBadRequest
	}
	return nil
}

// Start begins a grant of the export role to grantee, by granter, who must be
// the key's owner or a current holder. Nothing is granted until granter's
// card answers (Complete).
//
// appName is the portal's name for the app, shown on the card beside the app
// id; the card's signature commits to the id, not the name.
func (s *Store) Start(audience, appID, appName, granter, grantee string) (*Grant, error) {
	if err := checkShape(audience, appID); err != nil || grantee == "" || granter == "" {
		return nil, ErrBadRequest
	}
	appName = strings.TrimSpace(appName)
	if len(appName) > 80 || strings.ContainsAny(appName, "\n\r") {
		return nil, fmt.Errorf("%w: the app name is too long", ErrBadRequest)
	}
	if grantee == granter {
		return nil, fmt.Errorf("%w: you cannot grant yourself", ErrBadRequest)
	}
	if !s.isKeyOwner(s.db, audience, appID, granter) && !s.isHolder(s.db, audience, appID, granter) {
		return nil, ErrForbidden
	}
	if !s.onTeam(s.db, audience, appID, grantee) {
		return nil, fmt.Errorf("%w: the person is not on this app's team", ErrBadRequest)
	}
	if s.isHolder(s.db, audience, appID, grantee) {
		return nil, fmt.Errorf("%w: the person already holds the export role", ErrConflict)
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	g := &Grant{ID: hex.EncodeToString(b), Audience: audience, AppID: appID, AppName: appName, Grantee: grantee, Granter: granter,
		Status: "pending", ExpiresAt: s.now().Add(GrantWindow).Unix()}
	if _, err := s.db.Exec(`INSERT INTO export_role_grants (id, audience, app_id, app_name, grantee, granter, status, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`, g.ID, audience, appID, appName, grantee, granter, g.ExpiresAt); err != nil {
		return nil, err
	}
	return g, nil
}

// Get returns a grant to its granter only.
func (s *Store) Get(id, granter string) (*Grant, error) {
	s.Sweep()
	g := &Grant{}
	err := s.db.QueryRow(`SELECT id, audience, app_id, app_name, grantee, granter, status, expires_at FROM export_role_grants WHERE id = ?`, id).
		Scan(&g.ID, &g.Audience, &g.AppID, &g.AppName, &g.Grantee, &g.Granter, &g.Status, &g.ExpiresAt)
	if err != nil || g.Granter != granter {
		return nil, ErrNotFound
	}
	return g, nil
}

// PendingFor lists the grants waiting on this person's card.
func (s *Store) PendingFor(granter string) ([]*Grant, error) {
	s.Sweep()
	rows, err := s.db.Query(`SELECT id, audience, app_id, app_name, grantee, granter, status, expires_at FROM export_role_grants
		WHERE granter = ? AND status = 'pending' ORDER BY expires_at`, granter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g := &Grant{}
		if err := rows.Scan(&g.ID, &g.Audience, &g.AppID, &g.AppName, &g.Grantee, &g.Granter, &g.Status, &g.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Complete takes the card's answer, once. On approve the granter's authority
// and the grantee's place on the team are checked again: either may have
// changed since the grant was started.
func (s *Store) Complete(id, granter, decision string) (*Grant, error) {
	if decision != "approve" && decision != "decline" {
		return nil, ErrBadRequest
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	g := &Grant{}
	err = tx.QueryRow(`SELECT id, audience, app_id, app_name, grantee, granter, status, expires_at FROM export_role_grants WHERE id = ?`, id).
		Scan(&g.ID, &g.Audience, &g.AppID, &g.AppName, &g.Grantee, &g.Granter, &g.Status, &g.ExpiresAt)
	if err != nil || g.Granter != granter {
		return nil, ErrNotFound
	}
	now := s.now()
	if g.Status != "pending" {
		return nil, ErrAnswered
	}
	if now.Unix() > g.ExpiresAt {
		return nil, ErrExpired
	}
	ev := Event{AppID: g.AppID, GranteeSub: g.Grantee, ActorSub: granter, GrantID: g.ID, At: now.Unix(), audience: g.Audience}
	if decision == "decline" {
		g.Status, ev.Event = "declined", "declined"
	} else {
		if !s.isKeyOwner(tx, g.Audience, g.AppID, granter) && !s.isHolder(tx, g.Audience, g.AppID, granter) {
			return nil, ErrForbidden
		}
		if !s.onTeam(tx, g.Audience, g.AppID, g.Grantee) {
			return nil, fmt.Errorf("%w: the person is no longer on this app's team", ErrConflict)
		}
		if _, err := tx.Exec(`INSERT INTO roles (user_id, role, granted_by) VALUES (?, ?, ?) ON CONFLICT(user_id, role) DO NOTHING`,
			g.Grantee, Role(g.Audience, g.AppID, ExporterTier), granter); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO export_role_holders (audience, app_id, user_id, granted_by, granted_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(audience, app_id, user_id) DO UPDATE SET granted_by = excluded.granted_by, granted_at = excluded.granted_at`,
			g.Audience, g.AppID, g.Grantee, granter, now.Unix()); err != nil {
			return nil, err
		}
		g.Status, ev.Event = "granted", "granted"
	}
	if _, err := tx.Exec(`UPDATE export_role_grants SET status = ? WHERE id = ?`, g.Status, g.ID); err != nil {
		return nil, err
	}
	if err := s.record(tx, ev); err != nil {
		return nil, err
	}
	return g, tx.Commit()
}

// Remove takes the export role from target. The key's owner removes anyone,
// and with withGranted also everyone target granted, down the chain. A holder
// removes themselves and the holders they granted.
func (s *Store) Remove(audience, appID, actor, target string, withGranted bool) ([]string, error) {
	if err := checkShape(audience, appID); err != nil || target == "" {
		return nil, ErrBadRequest
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	owner := s.isKeyOwner(tx, audience, appID, actor)
	var grantedBy string
	err = tx.QueryRow(`SELECT granted_by FROM export_role_holders WHERE audience = ? AND app_id = ? AND user_id = ?`,
		audience, appID, target).Scan(&grantedBy)
	held := s.isHolder(tx, audience, appID, target)
	if err == sql.ErrNoRows && !held {
		if owner {
			return nil, ErrNotFound
		}
		return nil, ErrForbidden
	}
	switch {
	case owner:
	case withGranted:
		return nil, ErrForbidden // the owner's option only
	case actor == target && held:
	case grantedBy == actor && s.isHolder(tx, audience, appID, actor):
	default:
		return nil, ErrForbidden
	}
	victims := []string{target}
	if withGranted {
		for i := 0; i < len(victims); i++ {
			rows, err := tx.Query(`SELECT user_id FROM export_role_holders WHERE audience = ? AND app_id = ? AND granted_by = ?`,
				audience, appID, victims[i])
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil && !contains(victims, u) {
					victims = append(victims, u)
				}
			}
			rows.Close()
		}
	}
	for _, v := range victims {
		if err := s.removeTx(tx, audience, appID, v, actor); err != nil {
			return nil, err
		}
	}
	return victims, tx.Commit()
}

func (s *Store) removeTx(tx *sql.Tx, audience, appID, userID, actor string) error {
	if _, err := tx.Exec(`DELETE FROM roles WHERE user_id = ? AND role = ?`, userID, Role(audience, appID, ExporterTier)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM export_role_holders WHERE audience = ? AND app_id = ? AND user_id = ?`, audience, appID, userID); err != nil {
		return err
	}
	return s.record(tx, Event{AppID: appID, Event: "removed", GranteeSub: userID, ActorSub: actor, At: s.now().Unix(), audience: audience})
}

// OperatorRemoved records a removal an operator made with the admin token
// (DELETE /admin/roles), which already took the role away.
func (s *Store) OperatorRemoved(userID, role string) {
	audience, appID, ok := IsExporterRole(role)
	if !ok {
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM export_role_holders WHERE audience = ? AND app_id = ? AND user_id = ?`, audience, appID, userID); err != nil {
		return
	}
	if s.record(tx, Event{AppID: appID, Event: "removed", GranteeSub: userID, ActorSub: OperatorActor, At: s.now().Unix(), audience: audience}) == nil {
		_ = tx.Commit()
	}
}

// Listing is what a person may see of an app's export role.
type Listing struct {
	Holders []Holder `json:"holders"`
	Chain   []Event  `json:"chain,omitempty"`
}

// List gives the key's owner every holder and the chain, and a holder the
// holders they granted.
func (s *Store) List(audience, appID, actor string) (*Listing, error) {
	if err := checkShape(audience, appID); err != nil {
		return nil, err
	}
	owner := s.isKeyOwner(s.db, audience, appID, actor)
	if !owner && !s.isHolder(s.db, audience, appID, actor) {
		return nil, ErrForbidden
	}
	q := `SELECT user_id, granted_by, granted_at FROM export_role_holders WHERE audience = ? AND app_id = ?`
	args := []any{audience, appID}
	if !owner {
		q += ` AND granted_by = ?`
		args = append(args, actor)
	}
	rows, err := s.db.Query(q+` ORDER BY granted_at`, args...)
	if err != nil {
		return nil, err
	}
	l := &Listing{Holders: []Holder{}}
	for rows.Next() {
		var h Holder
		if rows.Scan(&h.UserID, &h.GrantedBy, &h.GrantedAt) == nil {
			l.Holders = append(l.Holders, h)
		}
	}
	rows.Close()
	if !owner {
		return l, nil
	}
	rows, err = s.db.Query(`SELECT event, grantee, actor, grant_id, at FROM export_role_chain WHERE audience = ? AND app_id = ? ORDER BY id`, audience, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e := Event{AppID: appID}
		if rows.Scan(&e.Event, &e.GranteeSub, &e.ActorSub, &e.GrantID, &e.At) == nil {
			l.Chain = append(l.Chain, e)
		}
	}
	return l, rows.Err()
}

// Sweep marks lapsed grants expired, and records and sends each.
func (s *Store) Sweep() {
	now := s.now().Unix()
	rows, err := s.db.Query(`SELECT id, audience, app_id, grantee, granter FROM export_role_grants WHERE status = 'pending' AND expires_at < ?`, now)
	if err != nil {
		return
	}
	var lapsed []Event
	for rows.Next() {
		var e Event
		if rows.Scan(&e.GrantID, &e.audience, &e.AppID, &e.GranteeSub, &e.ActorSub) == nil {
			e.Event, e.At = "expired", now
			lapsed = append(lapsed, e)
		}
	}
	rows.Close()
	for _, e := range lapsed {
		tx, err := s.db.Begin()
		if err != nil {
			return
		}
		res, err := tx.Exec(`UPDATE export_role_grants SET status = 'expired' WHERE id = ? AND status = 'pending'`, e.GrantID)
		if n, _ := res.RowsAffected(); err == nil && n == 1 && s.record(tx, e) == nil {
			_ = tx.Commit()
		} else {
			_ = tx.Rollback()
		}
	}
}

// record writes the chain and queues the notice, in the caller's transaction.
func (s *Store) record(tx *sql.Tx, e Event) error {
	if _, err := tx.Exec(`INSERT INTO export_role_chain (audience, app_id, event, grantee, actor, grant_id, at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.audience, e.AppID, e.Event, e.GranteeSub, e.ActorSub, e.GrantID, e.At); err != nil {
		return err
	}
	if s.out != nil {
		return s.out.enqueue(tx, e)
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ShortID is how a card and a team list name an account beside the name the
// person gave themselves: the first and last 8 characters of its fingerprint
// in this app's team (accountfp), never a part of the raw id, which its holder
// chose (it comes from their wallet's seed).
func ShortID(fp *accountfp.Fingerprinter, audience, appID, userID string) string {
	return accountfp.Short(fp.Of(accountfp.AppTeam(audience, appID), userID))
}

// DisplayName is how the card names a person: the name they gave privasys.id,
// never an email, or "member" and their short id (ShortID).
func DisplayName(db *store.DB, userID, shortID string) string {
	for _, k := range []string{"name", "given_name"} {
		var v string
		if db.QueryRow(`SELECT value FROM user_attributes WHERE user_id = ? AND key = ?`, userID, k).Scan(&v) == nil && strings.TrimSpace(v) != "" {
			if k == "given_name" {
				var f string
				_ = db.QueryRow(`SELECT value FROM user_attributes WHERE user_id = ? AND key = 'family_name'`, userID).Scan(&f)
				v = strings.TrimSpace(v + " " + f)
			}
			return v
		}
	}
	return "member " + shortID
}
