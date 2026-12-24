// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package sessions implements the unified per-(user, app, device) session
// row backing every JWT issued by the IdP. Each session has a stable
// `sid` that is embedded in id/access/refresh tokens and that the user
// can revoke from the wallet.
//
// The store is intentionally tiny and append-mostly: rows are created on
// first sign-in (or on first refresh-token rotation for legacy sessions
// minted before this package shipped), updated on each refresh, and
// soft-deleted on revoke.
package sessions

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// WalletSessionResolver resolves a short-lived wallet session token
// (issued by `/fido2/*/complete`) to a user_id. The wallet uses these
// tokens as its primary auth credential, so the session-management
// endpoints accept them in addition to OIDC access tokens.
type WalletSessionResolver func(token string) (string, bool)

// ErrNotFound is returned by lookups that match no row.
var ErrNotFound = errors.New("session not found")

// ErrRevoked is returned when a token presents a sid that has been
// revoked by the user. Callers must reject the token on this error.
var ErrRevoked = errors.New("session revoked")

// Session is a row in the unified sessions table.
type Session struct {
	SID        string
	UserID     string
	ClientID   string
	DeviceID   string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
}

// Store wraps the IdP DB with session-table operations.
type Store struct {
	db            *store.DB
	walletSession WalletSessionResolver
	onRevoke      func(sid string)
	// sectorOf names a client's subject sector, so a voucher can be checked
	// against the subject that client sees (internal/tokens/subject.go).
	sectorOf func(clientID string) string
	// clientName is the registered name of a client (SetClientNameResolver).
	clientName func(clientID string) string
	// appsOf names the attested apps a client stands for (OID 4.1 ids), so
	// a client's own subject reaches only those apps' enclaves.
	appsOf func(clientID string) []string
	// originOf says whether a page origin is one a client registered, so a
	// voucher's statement names only a site the client stands for.
	originOf func(clientID, origin string) (string, bool)
	// passkeysOf names the public keys (SEC1) of an identity's passkeys at
	// privasys.id: a voucher is signed by one of them or by nobody.
	passkeysOf func(userID string) ([][]byte, error)
	// toolApp names, for a tool client and an attested app, the subject
	// sector the person has at that app and the client a relationship row
	// for it belongs to; ok=false when the client is no tool client, and an
	// error when the app has no one subject (claimed by several clients).
	toolApp func(clientID, appID string) (sector, holderClient string, ok bool, err error)
	// appSubject names, for an attested app reached through a tool, the
	// app's id in its one written form, the subject sector the app's own
	// sign-in uses, and the client a relationship row belongs to.
	appSubject func(appID, toolClientID string) (id, sector, holderClient string, err error)
}

// SetToolAppResolver wires the client registry's tool-client lookup
// (clients.Registry.AppSubjectSector, for clients with AnyAppAudience).
func (s *Store) SetToolAppResolver(f func(clientID, appID string) (string, string, bool, error)) {
	s.toolApp = f
}

// SetPasskeysResolver wires the lookup of an identity's passkey keys.
func (s *Store) SetPasskeysResolver(f func(userID string) ([][]byte, error)) { s.passkeysOf = f }

// SetAppSubjectResolver wires the client registry's lookup of the subject an
// app knows a person by, for keys addressed to one app (apikeys.go).
func (s *Store) SetAppSubjectResolver(f func(appID, toolClientID string) (string, string, string, error)) {
	s.appSubject = f
}

// SetSectorResolver wires the client registry's sector lookup.
func (s *Store) SetSectorResolver(f func(clientID string) string) { s.sectorOf = f }

// SetClientNameResolver wires the client registry's names, for the list of a
// person's sessions.
func (s *Store) SetClientNameResolver(f func(clientID string) string) { s.clientName = f }

// SetAppsResolver wires the client registry's attested-apps lookup.
func (s *Store) SetAppsResolver(f func(clientID string) []string) { s.appsOf = f }

// SetOriginResolver wires the client registry's check of a page origin
// (clients.Client.AcceptsOrigin, or the identity provider's own origin): it
// gives the origin in its normal form, and whether the client registered it.
func (s *Store) SetOriginResolver(f func(clientID, origin string) (string, bool)) { s.originOf = f }

// SetWalletSessionResolver wires the FIDO2 wallet-session lookup into
// the auth path of /sessions/me and /sessions/{sid}/revoke. Optional
// — when nil only OIDC access tokens are accepted.
func (s *Store) SetWalletSessionResolver(r WalletSessionResolver) {
	s.walletSession = r
}

// New constructs a Store and ensures the sessions table exists.
func New(db *store.DB) (*Store, error) {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS sessions (
			sid          TEXT PRIMARY KEY,
			user_id      TEXT NOT NULL,
			client_id    TEXT NOT NULL,
			device_id    TEXT NOT NULL DEFAULT '',
			created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at   DATETIME NOT NULL,
			revoked_at   DATETIME,
			encauth_blob BLOB
		);
		CREATE INDEX IF NOT EXISTS idx_sessions_user
			ON sessions(user_id, revoked_at);
	`)
	if err != nil {
		return nil, fmt.Errorf("create sessions table: %w", err)
	}
	// Migration: add encauth_blob to existing tables. SQLite has no
	// IF NOT EXISTS for ALTER TABLE; check via PRAGMA first.
	rows, err := db.Query(`PRAGMA table_info(sessions)`)
	if err != nil {
		return nil, fmt.Errorf("inspect sessions: %w", err)
	}
	defer rows.Close()
	hasEncAuth := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt *string
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		if name == "encauth_blob" {
			hasEncAuth = true
		}
	}
	if !hasEncAuth {
		if _, err := db.Exec(`ALTER TABLE sessions ADD COLUMN encauth_blob BLOB`); err != nil {
			return nil, fmt.Errorf("add encauth_blob: %w", err)
		}
	}
	// Multi-app vouchers: one EncAuth per (sid, app_id), so a single wallet
	// ceremony can seal a session to several enclaves. Supersedes the single
	// sessions.encauth_blob column, which is kept for back-compat reads and
	// backfilled into this table below. (The `app_id` column holds the
	// workload digest — voucher field 4; name kept for schema back-compat.)
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS session_encauth (
			sid        TEXT NOT NULL,
			app_id     BLOB NOT NULL,
			host       TEXT NOT NULL DEFAULT '',
			blob       BLOB NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (sid, app_id)
		);
		CREATE INDEX IF NOT EXISTS idx_session_encauth_sid
			ON session_encauth(sid, created_at);
		CREATE INDEX IF NOT EXISTS idx_session_encauth_host
			ON session_encauth(sid, host);
	`); err != nil {
		return nil, fmt.Errorf("create session_encauth table: %w", err)
	}
	// Vouchers of version 2 (wire v3), one per (sid, workload digest), beside
	// the version 1 ones: a browser without the algorithms of v3 keeps using
	// its version 1 voucher for the same enclave.
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS session_encauth_v2 (
			sid             TEXT NOT NULL,
			workload_digest BLOB NOT NULL,
			host            TEXT NOT NULL DEFAULT '',
			blob            BLOB NOT NULL,
			created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (sid, workload_digest)
		);
		CREATE INDEX IF NOT EXISTS idx_session_encauth_v2_host
			ON session_encauth_v2(sid, host);
	`); err != nil {
		return nil, fmt.Errorf("create session_encauth_v2 table: %w", err)
	}
	// Migration: add the `host` selection hint to an existing table (the wallet
	// sends it at issuance; the browser SDK can't compute the workload digest,
	// so it selects vouchers by host — the enclave still re-verifies the
	// workload digest at consumption).
	if err := addColumnIfMissing(db, "session_encauth", "host",
		`ALTER TABLE session_encauth ADD COLUMN host TEXT NOT NULL DEFAULT ''`); err != nil {
		return nil, err
	}
	// Migration: the attribute set each grant covered (sorted canonical keys,
	// comma-joined). /authorize reads it back to compute the delta of a
	// widened request — the attribute step-up push. Empty = recorded by a
	// build that predates the column, treated as "no record".
	// How an API or app key was minted (wallet or platform) and for which
	// client, so an audit can tell a key a website asked for from one the
	// holder's wallet asked for. Empty on every other session, and on keys
	// minted before these columns existed.
	if err := addColumnIfMissing(db, "sessions", "minted_via",
		`ALTER TABLE sessions ADD COLUMN minted_via TEXT NOT NULL DEFAULT ''`); err != nil {
		return nil, err
	}
	if err := addColumnIfMissing(db, "sessions", "key_client",
		`ALTER TABLE sessions ADD COLUMN key_client TEXT NOT NULL DEFAULT ''`); err != nil {
		return nil, err
	}
	if err := addColumnIfMissing(db, "sessions", "granted_attrs",
		`ALTER TABLE sessions ADD COLUMN granted_attrs TEXT NOT NULL DEFAULT ''`); err != nil {
		return nil, err
	}
	if err := createFrameKeys(db); err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrateEncAuthBlobs(); err != nil {
		return nil, fmt.Errorf("migrate encauth blobs: %w", err)
	}
	if err := s.ensureHolders(); err != nil {
		return nil, fmt.Errorf("create app_holders: %w", err)
	}
	return s, nil
}

// addColumnIfMissing runs `alterSQL` to add `column` to `table` only when it is
// not already present (SQLite has no IF NOT EXISTS for ALTER TABLE ADD COLUMN).
func addColumnIfMissing(db *store.DB, table, column, alterSQL string) error {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return fmt.Errorf("inspect %s: %w", table, err)
	}
	has := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt *string
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == column {
			has = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !has {
		if _, err := db.Exec(alterSQL); err != nil {
			return fmt.Errorf("add %s.%s: %w", table, column, err)
		}
	}
	return nil
}

// migrateEncAuthBlobs backfills the per-(sid, app_id) table from any legacy
// single-voucher sessions.encauth_blob values. Idempotent (INSERT OR IGNORE);
// malformed legacy blobs are skipped rather than failing startup.
func (s *Store) migrateEncAuthBlobs() error {
	rows, err := s.db.Query(
		`SELECT sid, encauth_blob FROM sessions WHERE encauth_blob IS NOT NULL AND length(encauth_blob) > 0`)
	if err != nil {
		return err
	}
	type rec struct {
		sid  string
		blob []byte
	}
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.sid, &r.blob); err != nil {
			rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range recs {
		workloadDigest, err := workloadDigestFromEnvelope(r.blob)
		if err != nil {
			continue
		}
		if _, err := s.db.Exec(
			`INSERT OR IGNORE INTO session_encauth (sid, app_id, blob) VALUES (?, ?, ?)`,
			r.sid, workloadDigest, r.blob); err != nil {
			return err
		}
	}
	return nil
}

// NewSID returns a fresh, URL-safe session id (32 random bytes,
// base64url, no padding — distinct syntactic space from FIDO2 session
// tokens which are 64-char hex).
func NewSID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// Should never happen on supported platforms; panic so we don't
		// silently mint deterministic sids.
		panic(fmt.Sprintf("sessions: rand.Read: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Create inserts a new session row and returns it.
func (s *Store) Create(sid, userID, clientID, deviceID string, ttl time.Duration) (*Session, error) {
	if sid == "" {
		sid = NewSID()
	}
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	_, err := s.db.Exec(
		`INSERT INTO sessions (sid, user_id, client_id, device_id,
			created_at, last_seen_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sid, userID, clientID, deviceID, now, now, expiresAt,
	)
	if err != nil {
		return nil, fmt.Errorf("insert session: %w", err)
	}
	return &Session{
		SID: sid, UserID: userID, ClientID: clientID, DeviceID: deviceID,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: expiresAt,
	}, nil
}

// FindOrCreateForApp returns the most-recently-active non-revoked
// session for (userID, clientID, deviceID), creating a fresh row when
// none exists. Used by the wallet-driven EncAuth upload flow so the
// wallet does not need to know its sid ahead of time: it knows the
// user (from its session token) and the app (from the FIDO2 RP it
// just signed against).
func (s *Store) FindOrCreateForApp(userID, clientID, deviceID string, ttl time.Duration) (*Session, error) {
	row := s.db.QueryRow(
		`SELECT sid FROM sessions
		  WHERE user_id = ? AND client_id = ? AND device_id = ?
		    AND revoked_at IS NULL AND expires_at > ?
		  ORDER BY last_seen_at DESC LIMIT 1`,
		userID, clientID, deviceID, time.Now().UTC(),
	)
	var sid string
	switch err := row.Scan(&sid); err {
	case nil:
		_ = s.Touch(sid, ttl)
		return s.Get(sid)
	case sql.ErrNoRows:
		return s.Create("", userID, clientID, deviceID, ttl)
	default:
		return nil, err
	}
}

// SetGrantedAttributes records the attribute keys the grant behind `sid`
// covered — the effective requested set the holder decided on, not the
// values that arrived, so an attribute the holder saw and declined (or has
// no value for) does not re-prompt on every subsequent request.
func (s *Store) SetGrantedAttributes(sid string, keys []string) error {
	ks := append([]string(nil), keys...)
	sort.Strings(ks)
	_, err := s.db.Exec(`UPDATE sessions SET granted_attrs = ? WHERE sid = ?`,
		strings.Join(ks, ","), sid)
	return err
}

// GrantedAttributesForApp returns the attribute set recorded on the most
// recently active live session for (userID, clientID), or ok=false when no
// session carries a record (never signed in, or only under a build that
// predates granted_attrs — both mean "no standing grant to widen").
func (s *Store) GrantedAttributesForApp(userID, clientID string) (keys []string, ok bool) {
	row := s.db.QueryRow(
		`SELECT granted_attrs FROM sessions
		  WHERE user_id = ? AND client_id = ?
		    AND revoked_at IS NULL AND expires_at > ? AND granted_attrs != ''
		  ORDER BY last_seen_at DESC LIMIT 1`,
		userID, clientID, time.Now().UTC(),
	)
	var raw string
	if err := row.Scan(&raw); err != nil {
		return nil, false
	}
	return strings.Split(raw, ","), true
}

// Touch updates last_seen_at and (optionally) extends expires_at to
// `now + ttl`. Used on refresh-token rotation.
func (s *Store) Touch(sid string, extend time.Duration) error {
	now := time.Now().UTC()
	var res sql.Result
	var err error
	if extend > 0 {
		res, err = s.db.Exec(
			`UPDATE sessions
			    SET last_seen_at = ?, expires_at = ?
			  WHERE sid = ? AND revoked_at IS NULL`,
			now, now.Add(extend), sid,
		)
	} else {
		res, err = s.db.Exec(
			`UPDATE sessions SET last_seen_at = ?
			  WHERE sid = ? AND revoked_at IS NULL`,
			now, sid,
		)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Either unknown sid or revoked. Distinguish.
		var revoked sql.NullTime
		if err := s.db.QueryRow(`SELECT revoked_at FROM sessions WHERE sid = ?`, sid).Scan(&revoked); err != nil {
			return ErrNotFound
		}
		if revoked.Valid {
			return ErrRevoked
		}
		return ErrNotFound
	}
	return nil
}

// Get returns a session by sid (revoked rows included; check Revoked()).
func (s *Store) Get(sid string) (*Session, error) {
	var sess Session
	var revoked sql.NullTime
	err := s.db.QueryRow(
		`SELECT sid, user_id, client_id, device_id,
		        created_at, last_seen_at, expires_at, revoked_at
		   FROM sessions WHERE sid = ?`,
		sid,
	).Scan(&sess.SID, &sess.UserID, &sess.ClientID, &sess.DeviceID,
		&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &revoked)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid {
		t := revoked.Time
		sess.RevokedAt = &t
	}
	return &sess, nil
}

// IsActive returns true iff the sid exists, is not revoked, and is not
// expired. Used by every token-verification path.
func (s *Store) IsActive(sid string) bool {
	if sid == "" {
		return true // legacy tokens without a sid claim — treat as active
	}
	sess, err := s.Get(sid)
	if err != nil {
		return false
	}
	if sess.RevokedAt != nil {
		return false
	}
	if time.Now().After(sess.ExpiresAt) {
		return false
	}
	return true
}

// ListByUser returns the user's non-revoked sessions, most-recently-active
// first.
func (s *Store) ListByUser(userID string) ([]*Session, error) {
	rows, err := s.db.Query(
		`SELECT sid, user_id, client_id, device_id,
		        created_at, last_seen_at, expires_at
		   FROM sessions
		  WHERE user_id = ? AND revoked_at IS NULL
		  ORDER BY last_seen_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.SID, &sess.UserID, &sess.ClientID, &sess.DeviceID,
			&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, &sess)
	}
	return out, rows.Err()
}

// Revoke soft-deletes a session. Subsequent IsActive checks will return
// false; subsequent refresh-token rotations against the linked refresh
// row should be rejected by the caller.
func (s *Store) Revoke(sid string) error {
	now := time.Now().UTC()
	res, err := s.db.Exec(
		`UPDATE sessions SET revoked_at = ?
		  WHERE sid = ? AND revoked_at IS NULL`,
		now, sid,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return s.dropFrameKeys(sid)
}

// RevokeAllForUser ends every live session of an account, running the
// revoke hook for each as HandleRevoke does. A phone that is removed from
// the account, or replaced by a recovery, approved browser sessions that
// would otherwise keep rebinding on their vouchers for the rest of their
// 90 days; the SDK sees them end as signed-out and asks for one approval.
// Returns how many were ended.
func (s *Store) RevokeAllForUser(userID string) (int, error) {
	live, err := s.ListByUser(userID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, sess := range live {
		if err := s.Revoke(sess.SID); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return n, err
		}
		n++
		if s.onRevoke != nil {
			s.onRevoke(sess.SID)
		}
	}
	return n, nil
}

// CleanupExpired hard-deletes rows whose expires_at + 30d has passed.
// Revoked rows are kept for the same window so audit queries still work.
func (s *Store) CleanupExpired() {
	cutoff := time.Now().Add(-30 * 24 * time.Hour)
	s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, cutoff)
	s.db.Exec(`DELETE FROM session_frame_keys WHERE last_used_at < ?`, time.Now().UTC().Add(-frameKeyTTL))
}

// --- HTTP handlers --------------------------------------------------

// HandleListMine returns the current user's active sessions.
//
//	GET /sessions/me
//	Authorization: Bearer <access_token>
func (s *Store) HandleListMine(issuer *tokens.Issuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, _, err := s.authBearer(r, issuer)
		if err != nil {
			httpUnauth(w, err.Error())
			return
		}
		list, err := s.ListByUser(userID)
		if err != nil {
			httpErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := make([]map[string]any, 0, len(list))
		for _, sess := range list {
			name := "" // registered name; empty for a session that is no client's
			if s.clientName != nil {
				name = s.clientName(sess.ClientID)
			}
			out = append(out, map[string]any{
				"sid":          sess.SID,
				"client_id":    sess.ClientID,
				"client_name":  name,
				"device_id":    sess.DeviceID,
				"created_at":   sess.CreatedAt.Unix(),
				"last_seen_at": sess.LastSeenAt.Unix(),
				"expires_at":   sess.ExpiresAt.Unix(),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
	}
}

// HandleRevoke revokes a session id. The caller must present an access
// token whose `sub` matches the session's user_id (so a user can only
// revoke their own sessions).
//
//	POST /sessions/{sid}/revoke
//	Authorization: Bearer <access_token>
func (s *Store) HandleRevoke(issuer *tokens.Issuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, _, err := s.authBearer(r, issuer)
		if err != nil {
			httpUnauth(w, err.Error())
			return
		}
		sid := r.PathValue("sid")
		if sid == "" {
			httpErr(w, http.StatusBadRequest, "sid required")
			return
		}
		sess, err := s.Get(sid)
		if errors.Is(err, ErrNotFound) {
			httpErr(w, http.StatusNotFound, "session not found")
			return
		}
		if err != nil {
			httpErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if sess.UserID != userID {
			// Don't leak existence of other users' sessions.
			httpErr(w, http.StatusNotFound, "session not found")
			return
		}
		if err := s.Revoke(sid); err != nil && !errors.Is(err, ErrNotFound) {
			httpErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.onRevoke != nil {
			s.onRevoke(sid)
		}
		writeJSON(w, http.StatusOK, map[string]any{"revoked": sid})
	}
}

// SetRevokeHook registers a callback run after a user revokes a session
// through HandleRevoke (the spend-consent store follows its backing
// session this way).
func (s *Store) SetRevokeHook(f func(sid string)) {
	s.onRevoke = f
}

// AuthenticateBearer is the exported form of authBearer: it resolves the
// user behind a request's bearer (wallet session token or OIDC access
// token). Other packages that gate on "the signed-in user" share it.
func (s *Store) AuthenticateBearer(r *http.Request, issuer *tokens.Issuer) (userID, sid string, err error) {
	return s.authBearer(r, issuer)
}

// authBearer extracts and verifies a Bearer token, returning
// (sub, sid). Accepts two forms:
//   - "Bearer wallet:<token>" — short-lived wallet session token
//     issued by `/fido2/*/complete`. sid is returned empty.
//   - "Bearer <jwt>"          — OIDC access token. sid is the `sid`
//     claim, possibly empty for legacy tokens.
func (s *Store) authBearer(r *http.Request, issuer *tokens.Issuer) (string, string, error) {
	return s.authBearerFor(r, issuer, tokens.IsPlatformAudience)
}

// authBearerFor is authBearer for an endpoint that accepts the token audiences
// `accepted` names.
func (s *Store) authBearerFor(r *http.Request, issuer *tokens.Issuer, accepted func(aud string) bool) (string, string, error) {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || !strings.HasPrefix(auth, "Bearer ") {
		return "", "", errors.New("bearer token required")
	}
	token := auth[7:]
	if strings.HasPrefix(token, "wallet:") && s.walletSession != nil {
		walletToken := strings.TrimPrefix(token, "wallet:")
		if userID, ok := s.walletSession(walletToken); ok {
			return userID, "", nil
		}
		return "", "", errors.New("invalid or expired wallet session")
	}
	claims, err := issuer.VerifyAccessTokenFor(token, accepted)
	if err != nil {
		return "", "", err
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return "", "", errors.New("token missing sub")
	}
	sid, _ := claims["sid"].(string)
	return sub, sid, nil
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func httpUnauth(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	httpErr(w, http.StatusUnauthorized, msg)
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
