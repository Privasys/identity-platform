// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package store provides SQLite-backed persistence for the IdP.
package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/Privasys/idp/internal/push"
)

// DB wraps a SQLite connection with IdP-specific operations.
type DB struct {
	*sql.DB
}

// Open opens (or creates) the SQLite database at the given path and runs migrations.
func Open(path string) (*DB, error) {
	// Ensure directory exists.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	db, err := sql.Open(driverName, path+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	return &DB{db}, nil
}

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
		-- OIDC clients (relying parties that use this IdP).
		CREATE TABLE IF NOT EXISTS clients (
			client_id    TEXT PRIMARY KEY,
			client_name  TEXT NOT NULL,
			client_secret TEXT NOT NULL DEFAULT '',  -- bcrypt hash; empty = public client
			redirect_uris TEXT NOT NULL,  -- JSON array
			created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- The page origins an attested app is served on (JSON list), as the
		-- control plane that hosts the app reports them. A client accepts a
		-- sign-in from the origins of the apps it stands for.
		CREATE TABLE IF NOT EXISTS app_origins (
			app_id     TEXT PRIMARY KEY,  -- 32 lowercase hex
			origins    TEXT NOT NULL DEFAULT '[]',
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- FIDO2 users.
		CREATE TABLE IF NOT EXISTS users (
			user_id    TEXT PRIMARY KEY,  -- opaque ID (UUID)
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- Push tokens for wallet notifications (Expo push tokens).
		CREATE TABLE IF NOT EXISTS push_tokens (
			user_id    TEXT PRIMARY KEY REFERENCES users(user_id),
			push_token TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- Apps a holder has silenced, one row per (identity, app) they chose,
		-- stored only as a keyed hash of the pair. See internal/notifymute.
		CREATE TABLE IF NOT EXISTS notify_mutes (
			pair_hash  TEXT PRIMARY KEY,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- Which derivation root this database's subjects come from: a keyed
		-- check value of it, one row, written once. See derivation_root.go.
		CREATE TABLE IF NOT EXISTS derivation_root (
			id          INTEGER PRIMARY KEY CHECK (id = 1),
			check_value TEXT NOT NULL,
			created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- The check value of the subject root (tokens.UseSubjectRoot), the
		-- same way: one row, written once.
		CREATE TABLE IF NOT EXISTS subject_root (
			id          INTEGER PRIMARY KEY CHECK (id = 1),
			check_value TEXT NOT NULL,
			created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- FIDO2 credentials (one user can have multiple).
		CREATE TABLE IF NOT EXISTS credentials (
			credential_id TEXT PRIMARY KEY,  -- base64url-encoded
			user_id       TEXT NOT NULL REFERENCES users(user_id),
			public_key    BLOB NOT NULL,      -- COSE key bytes
			aaguid        TEXT NOT NULL DEFAULT '',
			sign_count    INTEGER NOT NULL DEFAULT 0,
			attestation_type TEXT NOT NULL DEFAULT 'none',
			created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE INDEX IF NOT EXISTS idx_credentials_user ON credentials(user_id);

		-- User profile attributes (consented data).
		CREATE TABLE IF NOT EXISTS user_attributes (
			user_id TEXT NOT NULL REFERENCES users(user_id),
			key     TEXT NOT NULL,
			value   TEXT NOT NULL,
			source  TEXT NOT NULL DEFAULT 'manual',
			PRIMARY KEY (user_id, key)
		);

		-- User roles for authorization.
		CREATE TABLE IF NOT EXISTS roles (
			user_id    TEXT NOT NULL REFERENCES users(user_id),
			role       TEXT NOT NULL,
			scope      TEXT NOT NULL DEFAULT '*',
			granted_by TEXT NOT NULL DEFAULT '',
			granted_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (user_id, role)
		);

		-- Refresh tokens for long-lived sessions.
		CREATE TABLE IF NOT EXISTS refresh_tokens (
			token_hash  TEXT PRIMARY KEY,       -- SHA-256 hash of the token
			user_id     TEXT NOT NULL REFERENCES users(user_id),
			client_id   TEXT NOT NULL,
			scope       TEXT NOT NULL DEFAULT '',
			expires_at  DATETIME NOT NULL,
			created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);

		-- Service accounts (machine users for JWT-bearer grant).
		CREATE TABLE IF NOT EXISTS service_accounts (
			account_id   TEXT PRIMARY KEY,
			display_name TEXT NOT NULL DEFAULT '',
			public_key   TEXT NOT NULL,          -- PEM-encoded RSA or EC public key
			key_id       TEXT NOT NULL DEFAULT '',
			created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- Recovery codes (generated on demand, one-time use).
		CREATE TABLE IF NOT EXISTS recovery_codes (
			user_id     TEXT NOT NULL REFERENCES users(user_id),
			code_hash   TEXT NOT NULL,          -- SHA-256 of 16-char code
			used_at     DATETIME,
			created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (user_id, code_hash)
		);

		-- Outstanding Expo push tickets awaiting their delivery receipt.
		CREATE TABLE IF NOT EXISTS push_tickets (
			ticket_id  TEXT PRIMARY KEY,
			user_id    TEXT NOT NULL,
			push_token TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		CREATE INDEX IF NOT EXISTS idx_push_tickets_created ON push_tickets(created_at);

		-- Guardian relationships for social recovery.
		CREATE TABLE IF NOT EXISTS guardians (
			user_id        TEXT NOT NULL REFERENCES users(user_id),
			guardian_id    TEXT NOT NULL REFERENCES users(user_id),
			status         TEXT NOT NULL DEFAULT 'pending',
			threshold      INTEGER NOT NULL DEFAULT 1,
			invited_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
			accepted_at    DATETIME,
			PRIMARY KEY (user_id, guardian_id)
		);

		-- Guardian invitations (email-based flow with deep link).
		-- No PII stored; email is used transiently for sending only.
		CREATE TABLE IF NOT EXISTS guardian_invites (
			invite_token    TEXT PRIMARY KEY,
			user_id         TEXT NOT NULL REFERENCES users(user_id),
			guardian_id     TEXT,
			status          TEXT NOT NULL DEFAULT 'pending',
			created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
			expires_at      DATETIME NOT NULL
		);

		-- Rate limiting for recovery attempts (keyed by device public key hash).
		CREATE TABLE IF NOT EXISTS recovery_rate_limits (
			device_key_hash TEXT NOT NULL,
			attempted_at    DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE INDEX IF NOT EXISTS idx_rate_limits_device
			ON recovery_rate_limits(device_key_hash, attempted_at);

		-- Active recovery requests.
		CREATE TABLE IF NOT EXISTS recovery_requests (
			request_id          TEXT PRIMARY KEY,
			user_id             TEXT NOT NULL REFERENCES users(user_id),
			code_verified       BOOLEAN NOT NULL DEFAULT FALSE,
			guardians_required  INTEGER NOT NULL DEFAULT 0,
			guardians_approved  INTEGER NOT NULL DEFAULT 0,
			status              TEXT NOT NULL DEFAULT 'pending',
			new_credential_id   TEXT NOT NULL DEFAULT '',
			created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
			expires_at          DATETIME NOT NULL
		);

		-- Per-guardian approval for recovery requests.
		CREATE TABLE IF NOT EXISTS recovery_approvals (
			request_id  TEXT NOT NULL REFERENCES recovery_requests(request_id),
			guardian_id TEXT NOT NULL REFERENCES users(user_id),
			approved    BOOLEAN NOT NULL,
			decided_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (request_id, guardian_id)
		);

		-- Sovereign backup: the wallet's root secrets (data root, pairwise
		-- seed) wrapped client-side under recovery-phrase-derived material.
		-- Opaque base64url ciphertext to the IdP; one blob per user,
		-- re-wrapped by the wallet at every phrase ceremony.
		CREATE TABLE IF NOT EXISTS sovereign_backups (
			user_id    TEXT PRIMARY KEY REFERENCES users(user_id),
			blob       TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- Grants index: where the holder has standing capabilities, so a
		-- recovered wallet knows which services to ask. Encrypted client-side
		-- under a key derived from the sovereign data root, so it can be
		-- written at approval time (the root is on the phone then, the
		-- recovery phrase is not). Opaque base64url ciphertext to the IdP.
		CREATE TABLE IF NOT EXISTS grants_indexes (
			user_id    TEXT PRIMARY KEY REFERENCES users(user_id),
			blob       TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- Identity recovery keys: one Ed25519 public key per identity, which
		-- the wallet derives from its seed and the relying party. Signing a
		-- challenge with the matching private key recovers THAT identity and
		-- no other. Nothing here relates one identity to another: each key is
		-- independent to anyone without the seed. See internal/recovery/identity.go.
		-- Identity index: the identities a wallet held before identities were
		-- derived from its seed, whose handles cannot be re-derived. Encrypted
		-- client-side under a key from the data root, like the grants index,
		-- and stored on the main account. Opaque ciphertext to the IdP.
		CREATE TABLE IF NOT EXISTS identity_indexes (
			user_id    TEXT PRIMARY KEY REFERENCES users(user_id),
			blob       TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- The reverse map of subjects to accounts (table "subjects", 2026-10-10
		-- to 2026-10-14) is gone: the IdP keeps no way back from a subject
		-- (internal/tokens/subject.go). Dropped below, once.
		DROP TABLE IF EXISTS subjects;

		CREATE TABLE IF NOT EXISTS identity_recovery_keys (
			user_id    TEXT PRIMARY KEY REFERENCES users(user_id),
			public_key BLOB NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		-- The usage-insights sign-in (clients/insights.go): for each app, the
		-- name shown and the exact runtime callbacks its dashboard returns
		-- to, as the control plane registers them.
		CREATE TABLE IF NOT EXISTS insights_apps (
			app_id        TEXT PRIMARY KEY,
			app_name      TEXT NOT NULL,
			redirect_uris TEXT NOT NULL DEFAULT '[]',
			updated_at    DATETIME DEFAULT CURRENT_TIMESTAMP
		);
	`)
	if err != nil {
		return err
	}

	// Migration: add client_secret column to existing databases.
	var hasSecret bool
	rows, err := db.Query("PRAGMA table_info(clients)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dfltValue *string
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return err
		}
		if name == "client_secret" {
			hasSecret = true
		}
	}
	if !hasSecret {
		_, err = db.Exec("ALTER TABLE clients ADD COLUMN client_secret TEXT NOT NULL DEFAULT ''")
		if err != nil {
			return err
		}
	}

	// Migration: add required_attributes column to clients.
	var hasRequiredAttrs bool
	raRows, err := db.Query("PRAGMA table_info(clients)")
	if err != nil {
		return err
	}
	defer raRows.Close()
	for raRows.Next() {
		var cid int
		var colName, ctype string
		var notnull int
		var dfltValue *string
		var pk int
		if err := raRows.Scan(&cid, &colName, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return err
		}
		if colName == "required_attributes" {
			hasRequiredAttrs = true
		}
	}
	if !hasRequiredAttrs {
		_, err = db.Exec("ALTER TABLE clients ADD COLUMN required_attributes TEXT NOT NULL DEFAULT '[]'")
		if err != nil {
			return err
		}
	}

	// Migration: billable relying-party columns. A client flagged billable_rp
	// is the paying consumer of attributes: at voucher-mint time its
	// billing_account_id (a management-service account UUID) is charged, and
	// rp_id is stamped into the voucher/disclosure audience.
	clientCols := map[string]bool{}
	ccRows, err := db.Query("PRAGMA table_info(clients)")
	if err != nil {
		return err
	}
	for ccRows.Next() {
		var cid, notnull, pk int
		var colName, ctype string
		var dflt *string
		if err := ccRows.Scan(&cid, &colName, &ctype, &notnull, &dflt, &pk); err != nil {
			ccRows.Close()
			return err
		}
		clientCols[colName] = true
	}
	ccRows.Close()
	for _, add := range []struct{ col, ddl string }{
		{"billable_rp", "ALTER TABLE clients ADD COLUMN billable_rp INTEGER NOT NULL DEFAULT 0"},
		{"billing_account_id", "ALTER TABLE clients ADD COLUMN billing_account_id TEXT NOT NULL DEFAULT ''"},
		{"rp_id", "ALTER TABLE clients ADD COLUMN rp_id TEXT NOT NULL DEFAULT ''"},
		// A non-enclave relying party that spends its users' credits publishes
		// its spend keys here (platform apps publish at their enclave origin).
		{"spend_jwks_uri", "ALTER TABLE clients ADD COLUMN spend_jwks_uri TEXT NOT NULL DEFAULT ''"},
		// The client's subject sector (internal/tokens/subject.go). Existing
		// clients get the shared sector, so nothing they hold changes until
		// one is moved deliberately; new third-party clients get their own.
		{"sector", "ALTER TABLE clients ADD COLUMN sector TEXT NOT NULL DEFAULT ''"},
		// A first-party control-plane client (the portal, the CLI): may hold
		// the platform audience, with the account and roles, whatever subject
		// it sees. Set by an operator only.
		{"platform", "ALTER TABLE clients ADD COLUMN platform INTEGER NOT NULL DEFAULT 0"},
		// The attested apps (OID 4.1 app ids, comma-separated, lowercase hex)
		// a client with its own subjects stands for: a sealed-session voucher
		// carrying that client's subject is accepted only for one of them.
		{"app_ids", "ALTER TABLE clients ADD COLUMN app_ids TEXT NOT NULL DEFAULT ''"},
		// The page origins (JSON list) allowed to run this client's sign-in,
		// beside the origins of its redirect URIs.
		{"allowed_origins", "ALTER TABLE clients ADD COLUMN allowed_origins TEXT NOT NULL DEFAULT '[]'"},
		// The relays (JSON list of wss URLs) this client's sign-ins may go
		// through. Empty means ours (clients.DefaultRelay).
		{"relays", "ALTER TABLE clients ADD COLUMN relays TEXT NOT NULL DEFAULT '[]'"},
		// The address of the client's privacy policy (https), or empty.
		{"privacy_policy_url", "ALTER TABLE clients ADD COLUMN privacy_policy_url TEXT NOT NULL DEFAULT ''"},
		// The external identity providers a client's users may sign in
		// with (JSON list of provider names). Empty means every provider
		// this identity provider is configured with; a list is enforced on
		// the social start path, so a page cannot widen it.
		{"social_providers", "ALTER TABLE clients ADD COLUMN social_providers TEXT NOT NULL DEFAULT '[]'"},
		{"federation", "ALTER TABLE clients ADD COLUMN federation TEXT NOT NULL DEFAULT ''"},
		// A tool client (the explorer, the portal's deploy sessions) that a
		// person uses to reach ANY attested app: it may be issued a token
		// and a voucher addressed to the one app the person connects to, in
		// the subject that app knows them by. Set by an operator only.
		{"any_app_audience", "ALTER TABLE clients ADD COLUMN any_app_audience INTEGER NOT NULL DEFAULT 0"},
		// Which root a client's own subjects come from (tokens/subject.go):
		// v1 the derivation root, v2 the subject root. Added as v1, so every
		// client that already had its own sector keeps the subjects it has.
		// Only clients.Registry's gate writes v2, when it gives a client its
		// own sector; nothing writes v1 after this.
		{"subject_root", "ALTER TABLE clients ADD COLUMN subject_root TEXT NOT NULL DEFAULT 'v1' CHECK (subject_root IN ('v1', 'v2'))"},
	} {
		if !clientCols[add.col] {
			if _, err = db.Exec(add.ddl); err != nil {
				return err
			}
		}
	}

	// Migration: rewrite whitelists naming a key whose bare spelling stopped
	// meaning "government verified" (see attribute_split.go). Data, not schema,
	// so it runs exactly once.
	if err := migrateAttributeAssuranceSplit(db); err != nil {
		return err
	}

	if err := migrateServiceAccounts(db); err != nil {
		return err
	}

	// Migration: backfill users rows for existing service accounts so that
	// FK constraints (roles, etc.) work uniformly for all principal types.
	_, err = db.Exec(`
		INSERT INTO users (user_id)
		SELECT account_id FROM service_accounts
		WHERE account_id NOT IN (SELECT user_id FROM users)
	`)
	if err != nil {
		return err
	}

	// Migration: columns of refresh_tokens (see RefreshToken). Existing rows
	// get '' in each: no associated session, an unknown origin, no key. A
	// build from before a column leaves it out of its INSERTs, which then
	// writes the same.
	rtColumns := map[string]bool{}
	rtRows, err := db.Query("PRAGMA table_info(refresh_tokens)")
	if err != nil {
		return err
	}
	defer rtRows.Close()
	for rtRows.Next() {
		var cid int
		var colName, ctype string
		var notnull int
		var dfltValue *string
		var pk int
		if err := rtRows.Scan(&cid, &colName, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return err
		}
		rtColumns[colName] = true
	}
	for _, col := range []struct{ name, def string }{
		{"sid", "TEXT NOT NULL DEFAULT ''"},
		{"origin", "TEXT NOT NULL DEFAULT ''"},
		{"frame_key", "TEXT NOT NULL DEFAULT ''"},
		{"auth_time", "INTEGER NOT NULL DEFAULT 0"},
		{"amr", "TEXT NOT NULL DEFAULT ''"},
	} {
		if !rtColumns[col.name] {
			if _, err := db.Exec("ALTER TABLE refresh_tokens ADD COLUMN " + col.name + " " + col.def); err != nil {
				return err
			}
		}
	}

	// Migration: wallet notification-sealing key alongside the push token.
	// App notifications seal their payload to this X25519 public key so no
	// content transits third-party push infrastructure in the clear.
	var hasEncPub bool
	ptRows, err := db.Query("PRAGMA table_info(push_tokens)")
	if err != nil {
		return err
	}
	defer ptRows.Close()
	for ptRows.Next() {
		var cid int
		var colName, ctype string
		var notnull int
		var dfltValue *string
		var pk int
		if err := ptRows.Scan(&cid, &colName, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return err
		}
		if colName == "enc_pub" {
			hasEncPub = true
		}
	}
	if !hasEncPub {
		if _, err := db.Exec("ALTER TABLE push_tokens ADD COLUMN enc_pub TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}

	if err := migrateDevices(db); err != nil {
		return err
	}
	// Migration: each phone's X-Wing push key (wallet E2), after
	// migrateDevices, which rebuilds push_tokens. Once a target has one, its
	// payloads are sealed to it alone, never to enc_pub again.
	if err := addPushTokenColumn(db, "xwing_pub", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := migrateHolderRecords(db); err != nil {
		return err
	}
	if err := migrateReachHandles(db); err != nil {
		return err
	}
	return migrateAccountDeletion(db)
}

// --- User operations ---

// UpsertPushToken stores or updates the Expo push token for a user.
func (db *DB) UpsertPushToken(userID, pushToken string) error {
	return db.UpsertDevicePushTarget(userID, "", pushToken, "", "")
}

// GetPushToken returns the stored push token for a user, or "" if none.
func (db *DB) GetPushToken(userID string) string {
	var token string
	db.QueryRow("SELECT push_token FROM push_tokens WHERE user_id = ?", userID).Scan(&token)
	return token
}

// UpsertPushTarget stores the push token plus the wallet's X25519
// notification-sealing public key (base64url raw 32 bytes; empty keeps
// any previously registered key).
func (db *DB) UpsertPushTarget(userID, pushToken, encPub string) error {
	return db.UpsertDevicePushTarget(userID, "", pushToken, encPub, "")
}

// MuteNotify records a silenced (identity, app) pair by its keyed hash.
// Idempotent.
func (db *DB) MuteNotify(pairHash string) error {
	_, err := db.Exec(
		`INSERT INTO notify_mutes (pair_hash) VALUES (?) ON CONFLICT(pair_hash) DO NOTHING`, pairHash)
	return err
}

// UnmuteNotify forgets a silenced pair. Idempotent.
func (db *DB) UnmuteNotify(pairHash string) error {
	_, err := db.Exec(`DELETE FROM notify_mutes WHERE pair_hash = ?`, pairHash)
	return err
}

// IsNotifyMuted reports whether this keyed hash names a silenced pair.
func (db *DB) IsNotifyMuted(pairHash string) bool {
	var one int
	return db.QueryRow(`SELECT 1 FROM notify_mutes WHERE pair_hash = ?`, pairHash).Scan(&one) == nil
}

// GetPushTarget returns the push token and sealing key for a user
// (either may be empty).
func (db *DB) GetPushTarget(userID string) (token, encPub string) {
	db.QueryRow("SELECT push_token, enc_pub FROM push_tokens WHERE user_id = ?", userID).Scan(&token, &encPub)
	return token, encPub
}

// Metrics holds aggregate usage statistics (no PII).
type Metrics struct {
	TotalUsers          int            `json:"total_users"`
	TotalCredentials    int            `json:"total_credentials"`
	TotalGuardians      int            `json:"total_guardians"`
	ActiveRecoveries    int            `json:"active_recoveries"`
	RegistrationsToday  int            `json:"registrations_today"`
	NewCredentialsToday int            `json:"new_credentials_today"`
	DailyRegistrations  map[string]int `json:"daily_registrations"` // last 30 days
}

// GetMetrics returns aggregate statistics without exposing any user data.
func (db *DB) GetMetrics() (*Metrics, error) {
	m := &Metrics{DailyRegistrations: make(map[string]int)}

	db.QueryRow("SELECT COUNT(*) FROM users").Scan(&m.TotalUsers)
	db.QueryRow("SELECT COUNT(*) FROM credentials").Scan(&m.TotalCredentials)
	db.QueryRow("SELECT COUNT(*) FROM guardians WHERE status = 'accepted'").Scan(&m.TotalGuardians)
	db.QueryRow("SELECT COUNT(*) FROM recovery_requests WHERE status = 'pending' AND expires_at > ?", time.Now()).Scan(&m.ActiveRecoveries)
	db.QueryRow("SELECT COUNT(*) FROM users WHERE created_at >= date('now', 'start of day')").Scan(&m.RegistrationsToday)
	db.QueryRow("SELECT COUNT(*) FROM credentials WHERE created_at >= date('now', 'start of day')").Scan(&m.NewCredentialsToday)

	// Daily registration counts for the last 30 days.
	rows, err := db.Query(`
		SELECT date(created_at) AS day, COUNT(*) AS cnt
		FROM users
		WHERE created_at >= date('now', '-30 days')
		GROUP BY day ORDER BY day
	`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var day string
			var cnt int
			if rows.Scan(&day, &cnt) == nil {
				m.DailyRegistrations[day] = cnt
			}
		}
	}

	return m, nil
}

// --- Credential operations ---

// CredentialInfo holds credential details for device management.
type CredentialInfo struct {
	CredentialID    string `json:"credential_id"`
	AAGUID          string `json:"aaguid"`
	AttestationType string `json:"attestation_type"`
	SignCount       int    `json:"sign_count"`
	CreatedAt       string `json:"created_at"`
}

// ListCredentials returns all FIDO2 credentials for a user.
func (db *DB) ListCredentials(userID string) ([]CredentialInfo, error) {
	rows, err := db.Query(
		`SELECT credential_id, aaguid, attestation_type, sign_count, created_at
		 FROM credentials WHERE user_id = ? ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var creds []CredentialInfo
	for rows.Next() {
		var c CredentialInfo
		if err := rows.Scan(&c.CredentialID, &c.AAGUID, &c.AttestationType, &c.SignCount, &c.CreatedAt); err != nil {
			continue
		}
		creds = append(creds, c)
	}
	if creds == nil {
		creds = []CredentialInfo{}
	}
	return creds, nil
}

// RevokeCredential removes a specific FIDO2 credential for a user.
func (db *DB) RevokeCredential(userID, credentialID string) error {
	res, err := db.Exec(
		"DELETE FROM credentials WHERE user_id = ? AND credential_id = ?",
		userID, credentialID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("credential not found")
	}
	return nil
}

// --- Role operations ---

// GetRoles returns all roles for a user.
func (db *DB) GetRoles(userID string) ([]string, error) {
	rows, err := db.Query("SELECT role FROM roles WHERE user_id = ?", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			continue
		}
		roles = append(roles, role)
	}
	return roles, nil
}

// RoleHolder is an account that holds a role.
type RoleHolder struct {
	UserID         string `json:"user_id"`
	ServiceAccount bool   `json:"service_account"`
}

// RoleHolders returns who holds a role, never nil.
func (db *DB) RoleHolders(role string) ([]RoleHolder, error) {
	rows, err := db.Query(
		`SELECT user_id, EXISTS(SELECT 1 FROM service_accounts WHERE account_id = user_id)
		   FROM roles WHERE role = ? ORDER BY user_id`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	holders := []RoleHolder{}
	for rows.Next() {
		var h RoleHolder
		if err := rows.Scan(&h.UserID, &h.ServiceAccount); err != nil {
			return nil, err
		}
		holders = append(holders, h)
	}
	return holders, rows.Err()
}

// HasRole reports whether a user holds exactly this role now. A lookup that
// fails is an error, never "no".
func (db *DB) HasRole(userID, role string) (bool, error) {
	var held bool
	err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM roles WHERE user_id = ? AND role = ?)", userID, role).Scan(&held)
	return held, err
}

// GrantRole assigns a role to a user.
func (db *DB) GrantRole(userID, role, grantedBy string) error {
	_, err := db.Exec(
		`INSERT INTO roles (user_id, role, granted_by) VALUES (?, ?, ?)
		 ON CONFLICT(user_id, role) DO NOTHING`,
		userID, role, grantedBy,
	)
	return err
}

// ErrUserUnknown says no account has the id a role was to be granted to.
var ErrUserUnknown = errors.New("no account with this user_id")

// GrantAppRole assigns an app's role to an account that exists, else
// ErrUserUnknown and nothing changes. With sole, the role has one holder:
// whoever held it before loses it in the same step.
func (db *DB) GrantAppRole(userID, role, grantedBy string, sole bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Written first, so the transaction holds the write lock from its start.
	if sole {
		if _, err := tx.Exec("DELETE FROM roles WHERE role = ? AND user_id != ?", role, userID); err != nil {
			return err
		}
	}
	res, err := tx.Exec(
		`INSERT INTO roles (user_id, role, granted_by) SELECT user_id, ?, ? FROM users WHERE user_id = ?
		 ON CONFLICT(user_id, role) DO NOTHING`,
		role, grantedBy, userID,
	)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		// Held already, or no such account.
		var known bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE user_id = ?)", userID).Scan(&known); err != nil {
			return err
		}
		if !known {
			return ErrUserUnknown
		}
	}
	return tx.Commit()
}

// RevokeRole removes a role and reports whether the account held it.
func (db *DB) RevokeRole(userID, role string) (held bool, err error) {
	res, err := db.Exec("DELETE FROM roles WHERE user_id = ? AND role = ?", userID, role)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// --- Refresh token operations ---

// Where a refresh token's sign-in came from.
const (
	// OriginUnknown is a token from before this was recorded.
	OriginUnknown = ""
	// OriginFrame is the sign-in frame's own flow.
	OriginFrame = "frame"
	// OriginOther is any other flow: a redirect, a device.
	OriginOther = "other"
)

// RefreshToken is one live refresh token. Every field is carried forward by
// its rotation.
type RefreshToken struct {
	UserID   string
	ClientID string
	Scope    string
	// SID is the unified session (internal/sessions), empty for legacy rows.
	// Revoking it invalidates all future rotations.
	SID string
	// Origin is one of the Origin constants.
	Origin string
	// FrameKey is the thumbprint of the key of the browser's sign-in frame,
	// empty while it has none. Once set it never changes.
	FrameKey string
	// AuthTime is when the person proved who they are at the sign-in (Unix
	// seconds), and AMR how, space separated: what the tokens of every
	// rotation repeat. 0 and "" when it is not known.
	AuthTime int64
	AMR      string
}

// StoreRefreshToken stores a hashed refresh token.
func (db *DB) StoreRefreshToken(tokenHash string, t RefreshToken, expiresAt time.Time) error {
	_, err := db.Exec(
		`INSERT INTO refresh_tokens (token_hash, user_id, client_id, scope, sid, origin, frame_key, auth_time, amr, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tokenHash, t.UserID, t.ClientID, t.Scope, t.SID, t.Origin, t.FrameKey, t.AuthTime, t.AMR, expiresAt,
	)
	return err
}

// ConsumeRefreshToken retrieves and deletes a refresh token (single-use
// rotation: the caller issues a new one).
func (db *DB) ConsumeRefreshToken(tokenHash string) (*RefreshToken, error) {
	t, err := db.PeekRefreshToken(tokenHash)
	res, delErr := db.Exec("DELETE FROM refresh_tokens WHERE token_hash = ?", tokenHash)
	if err != nil {
		return nil, err
	}
	if delErr != nil {
		return nil, fmt.Errorf("consume refresh token: %w", delErr)
	}
	// Another request may have consumed it since it was read.
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, fmt.Errorf("refresh token already used")
	}
	return t, nil
}

// DeleteRefreshToken deletes one refresh token of a client, and nothing else.
// Another client's token stays. It is no error when there is none.
func (db *DB) DeleteRefreshToken(tokenHash, clientID string) error {
	_, err := db.Exec("DELETE FROM refresh_tokens WHERE token_hash = ? AND client_id = ?", tokenHash, clientID)
	return err
}

// PeekRefreshToken reads a live refresh token without consuming it, so a
// request the identity provider refuses (a scope the grant does not cover)
// leaves the sign-in intact. ConsumeRefreshToken still does the single-use
// rotation once the request is accepted.
func (db *DB) PeekRefreshToken(tokenHash string) (*RefreshToken, error) {
	var t RefreshToken
	var expiresAt time.Time
	err := db.QueryRow(
		`SELECT user_id, client_id, scope, COALESCE(sid, ''), origin, frame_key, auth_time, amr, expires_at
		   FROM refresh_tokens WHERE token_hash = ?`,
		tokenHash,
	).Scan(&t.UserID, &t.ClientID, &t.Scope, &t.SID, &t.Origin, &t.FrameKey, &t.AuthTime, &t.AMR, &expiresAt)
	if err != nil {
		return nil, fmt.Errorf("refresh token not found: %w", err)
	}
	if time.Now().After(expiresAt) {
		return nil, fmt.Errorf("refresh token expired")
	}
	return &t, nil
}

// CleanupExpiredRefreshTokens removes expired refresh tokens.
func (db *DB) CleanupExpiredRefreshTokens() {
	db.Exec("DELETE FROM refresh_tokens WHERE expires_at < ?", time.Now())
}

// --- Sovereign backup operations ---

// PutSovereignBackup stores (or replaces) a user's sovereign backup blob.
// UserExists reports whether an account id is one of this IdP's. The one
// forward check a shared-sector flow may make on an identifier an app hands
// back: in that sector the subject IS the account id.
// EnsureUser records a principal in the users table when it is not there
// yet, so that rows which reference it (refresh tokens, roles, push tokens)
// can be written. A federated sign-in ("microsoft:<id>", "google:<id>")
// creates no wallet account and had no users row, so every refresh token
// for such a person failed its foreign key.
func (db *DB) EnsureUser(userID string) error {
	if ReservedAccountID(userID) {
		return ErrReservedAccountID
	}
	_, err := db.Exec(
		`INSERT INTO users (user_id) VALUES (?)
		 ON CONFLICT(user_id) DO NOTHING`,
		userID,
	)
	return err
}

func (db *DB) UserExists(userID string) bool {
	var one int
	return userID != "" && db.QueryRow("SELECT 1 FROM users WHERE user_id = ?", userID).Scan(&one) == nil
}

// ErrRecoveryKeyMismatch is returned when an identity already has a different
// recovery key. Keys are set once: replacing one would let whoever holds a
// session swap in a key of their own and recover the identity later.
var ErrRecoveryKeyMismatch = errors.New("a different recovery key is already registered")

// SetIdentityRecoveryKey records an identity's recovery public key. Setting the
// same key again is a no-op; a different key is refused.
func (db *DB) SetIdentityRecoveryKey(userID string, publicKey []byte) error {
	existing, err := db.GetIdentityRecoveryKey(userID)
	if err != nil {
		return err
	}
	if existing != nil {
		if bytes.Equal(existing, publicKey) {
			return nil
		}
		return ErrRecoveryKeyMismatch
	}
	_, err = db.Exec(
		"INSERT INTO identity_recovery_keys (user_id, public_key) VALUES (?, ?) ON CONFLICT(user_id) DO NOTHING",
		userID, publicKey,
	)
	return err
}

// GetIdentityRecoveryKey returns an identity's recovery public key, or nil.
func (db *DB) GetIdentityRecoveryKey(userID string) ([]byte, error) {
	var key []byte
	err := db.QueryRow("SELECT public_key FROM identity_recovery_keys WHERE user_id = ?", userID).Scan(&key)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return key, err
}

func (db *DB) PutSovereignBackup(userID, blob string) error {
	_, err := db.Exec(`
		INSERT INTO sovereign_backups (user_id, blob, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(user_id) DO UPDATE SET
			blob = excluded.blob, updated_at = CURRENT_TIMESTAMP`,
		userID, blob,
	)
	return err
}

// GetSovereignBackup returns a user's sovereign backup blob, or "" when
// none is stored.
func (db *DB) GetSovereignBackup(userID string) (string, error) {
	var blob string
	err := db.QueryRow(
		"SELECT blob FROM sovereign_backups WHERE user_id = ?", userID,
	).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return blob, err
}

// --- Grants index operations ---

// PutGrantsIndex stores (or replaces) a user's encrypted grants index.
func (db *DB) PutGrantsIndex(userID, blob string) error {
	_, err := db.Exec(`
		INSERT INTO grants_indexes (user_id, blob, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(user_id) DO UPDATE SET
			blob = excluded.blob, updated_at = CURRENT_TIMESTAMP`,
		userID, blob,
	)
	return err
}

// GetGrantsIndex returns a user's encrypted grants index, or "" when none
// is stored.
func (db *DB) GetGrantsIndex(userID string) (string, error) {
	var blob string
	err := db.QueryRow(
		"SELECT blob FROM grants_indexes WHERE user_id = ?", userID,
	).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return blob, err
}

// PutIdentityIndex stores (or replaces) a user's encrypted identity index.
func (db *DB) PutIdentityIndex(userID, blob string) error {
	_, err := db.Exec(`
		INSERT INTO identity_indexes (user_id, blob, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(user_id) DO UPDATE SET
			blob = excluded.blob, updated_at = CURRENT_TIMESTAMP`,
		userID, blob,
	)
	return err
}

// GetIdentityIndex returns a user's encrypted identity index, or "".
func (db *DB) GetIdentityIndex(userID string) (string, error) {
	var blob string
	err := db.QueryRow("SELECT blob FROM identity_indexes WHERE user_id = ?", userID).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return blob, err
}

// --- Recovery code operations ---

// StoreRecoveryCodes stores hashed recovery codes for a user, replacing any existing ones.
func (db *DB) StoreRecoveryCodes(userID string, codeHashes []string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Delete existing codes.
	_, err = tx.Exec("DELETE FROM recovery_codes WHERE user_id = ?", userID)
	if err != nil {
		return err
	}

	for _, hash := range codeHashes {
		_, err = tx.Exec(
			"INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)",
			userID, hash,
		)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

// DeleteRecoveryCodes removes all recovery codes for a user.
func (db *DB) DeleteRecoveryCodes(userID string) error {
	_, err := db.Exec("DELETE FROM recovery_codes WHERE user_id = ?", userID)
	return err
}

// VerifyRecoveryCode checks if an unused recovery code matches for the user.
// Returns true and consumes the code if valid.
func (db *DB) VerifyRecoveryCode(userID, codeHash string) (bool, error) {
	res, err := db.Exec(
		"UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
		time.Now(), userID, codeHash,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// FindUserByRecoveryCode checks a code hash against all users' unused codes
// and returns the matching user_id. It does NOT consume the code: consumption
// happens at recovery COMPLETION (CompleteRecovery deletes all of the user's
// codes). Consuming at begin meant any client-side failure after a successful
// begin — or an abandoned/expired request — permanently burnt the single-use
// phrase and locked the user out with the phrase in hand.
func (db *DB) FindUserByRecoveryCode(codeHash string) (string, error) {
	var userID string
	err := db.QueryRow(
		"SELECT user_id FROM recovery_codes WHERE code_hash = ? AND used_at IS NULL LIMIT 1",
		codeHash,
	).Scan(&userID)
	if err != nil {
		return "", fmt.Errorf("invalid recovery code")
	}
	return userID, nil
}

// CountCredentials reports how many credentials a user currently has.
//
// Zero means either a brand-new account or one whose credentials were just
// revoked by a recovery, and both want the same thing: the registration about
// to happen mints a fresh recovery phrase and retires whatever came before.
func (db *DB) CountCredentials(userID string) (int, error) {
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM credentials WHERE user_id = ?", userID).Scan(&count)
	return count, err
}

// MarkRecoveryCodesUsed retires every unused recovery code for a user.
//
// Retire rather than delete: FindUserByRecoveryCode already filters on
// used_at IS NULL, so a retired phrase stops working while the row survives to
// say that it once existed. The column was in the schema from the start and
// nothing ever wrote it, which meant a phrase was valid for ever, including
// after the recovery that was supposed to consume it.
func (db *DB) MarkRecoveryCodesUsed(userID string) error {
	_, err := db.Exec(
		"UPDATE recovery_codes SET used_at = CURRENT_TIMESTAMP WHERE user_id = ? AND used_at IS NULL",
		userID,
	)
	return err
}

// HasRecoveryCodes checks if a user has any unused recovery codes.
func (db *DB) HasRecoveryCodes(userID string) (int, error) {
	var count int
	err := db.QueryRow(
		"SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
		userID,
	).Scan(&count)
	return count, err
}

// --- Guardian operations ---

// AddGuardian creates a pending guardian relationship (e.g. via QR code scan).
func (db *DB) AddGuardian(userID, guardianID string, threshold int) error {
	_, err := db.Exec(
		`INSERT INTO guardians (user_id, guardian_id, status, threshold)
		 VALUES (?, ?, 'pending', ?)
		 ON CONFLICT(user_id, guardian_id) DO UPDATE SET status = 'pending', threshold = excluded.threshold`,
		userID, guardianID, threshold,
	)
	return err
}

// RespondToGuardianInvite lets a guardian accept or decline.
func (db *DB) RespondToGuardianInvite(userID, guardianID string, accept bool) error {
	status := "declined"
	if accept {
		status = "accepted"
	}
	res, err := db.Exec(
		`UPDATE guardians SET status = ?, accepted_at = CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE NULL END
		 WHERE user_id = ? AND guardian_id = ? AND status = 'pending'`,
		status, accept, userID, guardianID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("no pending invitation found")
	}
	return nil
}

// RemoveGuardian deletes a guardian relationship.
func (db *DB) RemoveGuardian(userID, guardianID string) error {
	_, err := db.Exec("DELETE FROM guardians WHERE user_id = ? AND guardian_id = ?", userID, guardianID)
	return err
}

// GuardianInfo holds guardian details.
type GuardianInfo struct {
	GuardianID string `json:"guardian_id"`
	Status     string `json:"status"`
	InvitedAt  string `json:"invited_at"`
	AcceptedAt string `json:"accepted_at,omitempty"`
}

// ListGuardians returns all guardians for a user.
func (db *DB) ListGuardians(userID string) ([]GuardianInfo, int, error) {
	rows, err := db.Query(
		`SELECT g.guardian_id, g.status, g.invited_at, COALESCE(g.accepted_at, '')
		 FROM guardians g WHERE g.user_id = ?`,
		userID,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var guardians []GuardianInfo
	for rows.Next() {
		var g GuardianInfo
		if err := rows.Scan(&g.GuardianID, &g.Status, &g.InvitedAt, &g.AcceptedAt); err != nil {
			continue
		}
		guardians = append(guardians, g)
	}

	// Get threshold (same for all guardians of this user, stored on each row).
	var threshold int
	db.QueryRow("SELECT COALESCE(MAX(threshold), 0) FROM guardians WHERE user_id = ?", userID).Scan(&threshold)

	if guardians == nil {
		guardians = []GuardianInfo{}
	}
	return guardians, threshold, nil
}

// ListPendingGuardianInvites returns guardian invitations addressed to this user (as guardian).
func (db *DB) ListPendingGuardianInvites(guardianID string) ([]map[string]string, error) {
	rows, err := db.Query(
		`SELECT g.user_id, g.invited_at
		 FROM guardians g
		 WHERE g.guardian_id = ? AND g.status = 'pending'`,
		guardianID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var invites []map[string]string
	for rows.Next() {
		var userID, invitedAt string
		if err := rows.Scan(&userID, &invitedAt); err != nil {
			continue
		}
		invites = append(invites, map[string]string{
			"user_id":    userID,
			"invited_at": invitedAt,
		})
	}
	if invites == nil {
		invites = []map[string]string{}
	}
	return invites, nil
}

// GetAcceptedGuardianCount returns the number of accepted guardians and the threshold.
func (db *DB) GetAcceptedGuardianCount(userID string) (int, int, error) {
	var count, threshold int
	err := db.QueryRow(
		`SELECT COUNT(*), COALESCE(MAX(threshold), 0)
		 FROM guardians WHERE user_id = ? AND status = 'accepted'`,
		userID,
	).Scan(&count, &threshold)
	// A threshold above the number of accepted guardians could never be met,
	// and a recovery waiting on it would wait for ever.
	if threshold > count {
		threshold = count
	}
	return count, threshold, err
}

// --- Guardian invite operations (email-based flow) ---

// CreateGuardianInvite stores a new guardian invitation (no PII stored).
func (db *DB) CreateGuardianInvite(inviteToken, userID string, expiresAt time.Time) error {
	_, err := db.Exec(
		`INSERT INTO guardian_invites (invite_token, user_id, expires_at)
		 VALUES (?, ?, ?)`,
		inviteToken, userID, expiresAt,
	)
	return err
}

// GetGuardianInvite retrieves an invitation by token.
type GuardianInvite struct {
	InviteToken string
	UserID      string
	GuardianID  string
	Status      string
	ExpiresAt   time.Time
}

func (db *DB) GetGuardianInvite(inviteToken string) (*GuardianInvite, error) {
	var inv GuardianInvite
	var guardianID sql.NullString
	err := db.QueryRow(
		`SELECT invite_token, user_id, guardian_id, status, expires_at
		 FROM guardian_invites WHERE invite_token = ?`,
		inviteToken,
	).Scan(&inv.InviteToken, &inv.UserID, &guardianID, &inv.Status, &inv.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("invitation not found")
	}
	if guardianID.Valid {
		inv.GuardianID = guardianID.String
	}
	if time.Now().After(inv.ExpiresAt) {
		db.Exec("UPDATE guardian_invites SET status = 'expired' WHERE invite_token = ?", inviteToken)
		return nil, fmt.Errorf("invitation expired")
	}
	return &inv, nil
}

// AcceptGuardianInvite marks an invitation as accepted and sets the guardian_id.
func (db *DB) AcceptGuardianInvite(inviteToken, guardianID string) error {
	res, err := db.Exec(
		`UPDATE guardian_invites SET status = 'accepted', guardian_id = ?
		 WHERE invite_token = ? AND status = 'pending'`,
		guardianID, inviteToken,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("invitation not found or already resolved")
	}
	return nil
}

// GuardianInviteRateCheck returns the number of invitations sent by this user today.
func (db *DB) GuardianInviteRateCheck(userID string) (int, error) {
	var count int
	err := db.QueryRow(
		`SELECT COUNT(*) FROM guardian_invites WHERE user_id = ? AND created_at > ?`,
		userID, time.Now().Add(-24*time.Hour),
	).Scan(&count)
	return count, err
}

// CleanupExpiredGuardianInvites removes expired guardian invitations.
func (db *DB) CleanupExpiredGuardianInvites() {
	db.Exec("UPDATE guardian_invites SET status = 'expired' WHERE expires_at < ? AND status = 'pending'", time.Now())
}

// --- Recovery request operations ---

// CreateRecoveryRequest starts a new recovery process.
func (db *DB) CreateRecoveryRequest(requestID, userID string, guardiansRequired int, expiresAt time.Time) error {
	_, err := db.Exec(
		`INSERT INTO recovery_requests (request_id, user_id, guardians_required, expires_at)
		 VALUES (?, ?, ?, ?)`,
		requestID, userID, guardiansRequired, expiresAt,
	)
	return err
}

// GetRecoveryRequest retrieves a recovery request.
type RecoveryRequest struct {
	RequestID         string
	UserID            string
	CodeVerified      bool
	GuardiansRequired int
	GuardiansApproved int
	Status            string
	ExpiresAt         time.Time
}

func (db *DB) GetRecoveryRequest(requestID string) (*RecoveryRequest, error) {
	var r RecoveryRequest
	err := db.QueryRow(
		`SELECT request_id, user_id, code_verified,
		        guardians_required, guardians_approved, status, expires_at
		 FROM recovery_requests WHERE request_id = ?`,
		requestID,
	).Scan(&r.RequestID, &r.UserID, &r.CodeVerified,
		&r.GuardiansRequired, &r.GuardiansApproved, &r.Status, &r.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if time.Now().After(r.ExpiresAt) {
		db.Exec("UPDATE recovery_requests SET status = 'expired' WHERE request_id = ?", requestID)
		return nil, fmt.Errorf("recovery request expired")
	}
	return &r, nil
}

// UpdateRecoveryCodeVerified marks the recovery code as verified on a request.
func (db *DB) UpdateRecoveryCodeVerified(requestID string) error {
	_, err := db.Exec(
		`UPDATE recovery_requests SET code_verified = TRUE WHERE request_id = ?`,
		requestID,
	)
	return err
}

// ApproveRecovery records a guardian's approval and increments the count.
// ErrNotAGuardian is returned when the caller is not an accepted guardian of
// the account a recovery request is for, or the request is not open.
var ErrNotAGuardian = errors.New("not a guardian of this account, or the request is not open")

func (db *DB) ApproveRecovery(requestID, guardianID string, approved bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Only an accepted guardian of the account being recovered may answer, and
	// only while the request is open. Without this, any signed-in identity that
	// learned a request id could approve someone else's recovery.
	var allowed int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM recovery_requests rr
		 JOIN guardians g ON g.user_id = rr.user_id AND g.guardian_id = ? AND g.status = 'accepted'
		 WHERE rr.request_id = ? AND rr.status = 'pending' AND rr.expires_at > ?`,
		guardianID, requestID, time.Now(),
	).Scan(&allowed); err != nil {
		return err
	}
	if allowed == 0 {
		return ErrNotAGuardian
	}

	res, err := tx.Exec(
		`INSERT INTO recovery_approvals (request_id, guardian_id, approved)
		 VALUES (?, ?, ?) ON CONFLICT(request_id, guardian_id) DO NOTHING`,
		requestID, guardianID, approved,
	)
	if err != nil {
		return err
	}
	// A guardian answers once. A second approval from the same guardian used to
	// count again, so one guardian could meet any threshold alone.
	if n, _ := res.RowsAffected(); n == 0 {
		return tx.Commit()
	}

	if approved {
		_, err = tx.Exec(
			`UPDATE recovery_requests SET guardians_approved = guardians_approved + 1 WHERE request_id = ?`,
			requestID,
		)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

// CompleteRecovery marks the recovery as completed and revokes old credentials.
func (db *DB) CompleteRecovery(requestID, userID string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Mark request completed.
	_, err = tx.Exec(
		"UPDATE recovery_requests SET status = 'completed' WHERE request_id = ?",
		requestID,
	)
	if err != nil {
		return err
	}

	// Revoke all existing FIDO2 credentials (new one will be registered).
	_, err = tx.Exec("DELETE FROM credentials WHERE user_id = ?", userID)
	if err != nil {
		return err
	}

	// The recovery codes are DELIBERATELY LEFT ALONE here.
	//
	// This used to delete them, one statement after deleting every credential.
	// Between those two lines and a successful device registration the account
	// had no credential and no phrase, so anything that interrupted the flow
	// left it permanently unreachable. A tester lost an account to exactly that:
	// recovery completed, the registration call failed at the TLS layer, and the
	// phrase that had just worked was already gone.
	//
	// The phrase is retired instead when the replacement credential exists, in
	// fido2/register/complete, which is the first moment the account is usable
	// again. Until then the holder can retry with the same phrase.

	// Invalidate all refresh tokens.
	_, err = tx.Exec("DELETE FROM refresh_tokens WHERE user_id = ?", userID)
	if err != nil {
		return err
	}

	// And the push targets: the phone that registered them is the one being
	// replaced, and it holds the keys that open what it would receive. The new
	// phone registers its own as soon as it is signed in.
	if _, err = tx.Exec("DELETE FROM push_tokens WHERE user_id = ?", userID); err != nil {
		return err
	}

	return tx.Commit()
}

// CleanupExpiredRecoveryRequests removes expired recovery requests.
func (db *DB) CleanupExpiredRecoveryRequests() {
	db.Exec("DELETE FROM recovery_approvals WHERE request_id IN (SELECT request_id FROM recovery_requests WHERE expires_at < ?)", time.Now())
	db.Exec("DELETE FROM recovery_requests WHERE expires_at < ?", time.Now())
}

// ListActiveRecoveryRequests returns pending recovery requests for a user's guardians.
func (db *DB) ListActiveRecoveryRequests(guardianID string) ([]map[string]string, error) {
	rows, err := db.Query(
		`SELECT rr.request_id, rr.user_id, rr.created_at
		 FROM recovery_requests rr
		 JOIN guardians g ON g.user_id = rr.user_id AND g.guardian_id = ?
		 WHERE rr.status = 'pending' AND rr.expires_at > ? AND g.status = 'accepted'
		 AND rr.request_id NOT IN (SELECT request_id FROM recovery_approvals WHERE guardian_id = ?)`,
		guardianID, time.Now(), guardianID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var requests []map[string]string
	for rows.Next() {
		var requestID, userID, createdAt string
		if err := rows.Scan(&requestID, &userID, &createdAt); err != nil {
			continue
		}
		requests = append(requests, map[string]string{
			"request_id": requestID,
			"user_id":    userID,
			"created_at": createdAt,
		})
	}
	if requests == nil {
		requests = []map[string]string{}
	}
	return requests, nil
}

// --- Recovery rate limiting ---

// CheckRecoveryRateLimit returns the number of recovery attempts from this device today.
func (db *DB) CheckRecoveryRateLimit(deviceKeyHash string) (int, error) {
	var count int
	err := db.QueryRow(
		`SELECT COUNT(*) FROM recovery_rate_limits WHERE device_key_hash = ? AND attempted_at > ?`,
		deviceKeyHash, time.Now().Add(-24*time.Hour),
	).Scan(&count)
	return count, err
}

// RecordRecoveryAttempt records a recovery attempt for rate limiting.
func (db *DB) RecordRecoveryAttempt(deviceKeyHash string) error {
	_, err := db.Exec(
		`INSERT INTO recovery_rate_limits (device_key_hash) VALUES (?)`,
		deviceKeyHash,
	)
	return err
}

// CleanupExpiredRateLimits removes old rate limit entries.
func (db *DB) CleanupExpiredRateLimits() {
	db.Exec("DELETE FROM recovery_rate_limits WHERE attempted_at < ?", time.Now().Add(-24*time.Hour))
}

// RecoveryAccountSummary is what a holder is shown BEFORE a recovery is
// completed, so they can tell whether the phrase they typed matched the
// account they meant.
//
// It exists because recovery finds an account BY PHRASE and used to say
// nothing about which one it found, while the next step deleted that account's
// credentials. Someone holding phrases for two accounts recovered the wrong one
// and only discovered it afterwards, from a relying party showing an identity
// with no permissions (2026-07-30, again 2026-09-04).
//
// Everything here is already implied by holding the phrase, which grants full
// control of the account, so none of it is a disclosure the phrase did not
// already make.
type RecoveryAccountSummary struct {
	UserID    string `json:"user_id"`
	CreatedAt string `json:"created_at,omitempty"`
	// Registered devices that completing the recovery will revoke.
	CredentialCount int `json:"credential_count"`
	// Roles held, as a count only: enough to tell an account that owns things
	// from one that owns nothing, without listing what.
	RoleCount int `json:"role_count"`
}

// GetRecoveryAccountSummary describes an account for the pre-recovery
// confirmation screen. Missing optional columns are left empty rather than
// failing: the summary is an aid to recognition, and a partial one still beats
// the opaque id on its own.
func (db *DB) GetRecoveryAccountSummary(userID string) (RecoveryAccountSummary, error) {
	s := RecoveryAccountSummary{UserID: userID}

	// Only columns the current schema defines. Name and email were read here
	// from columns an older schema had; on a database created since, the query
	// failed and the summary came back empty. The IdP keeps no name or email,
	// so the summary is the id, its age and the counts below.
	var created sql.NullString
	if err := db.QueryRow(
		"SELECT created_at FROM users WHERE user_id = ?", userID,
	).Scan(&created); err != nil {
		return s, err
	}
	s.CreatedAt = created.String

	_ = db.QueryRow("SELECT COUNT(*) FROM credentials WHERE user_id = ?", userID).Scan(&s.CredentialCount)
	_ = db.QueryRow("SELECT COUNT(*) FROM roles WHERE user_id = ?", userID).Scan(&s.RoleCount)
	return s, nil
}

// --- Push tickets ---------------------------------------------------------
//
// Expo answers a send with a TICKET, and the ticket later yields a RECEIPT
// which is where most delivery failures actually surface. Reading receipts
// needs the ticket ids to outlive the request that produced them, hence this
// table. Rows are short-lived: the sweep deletes each one as soon as it has an
// answer, and drops anything Expo has still not answered for well past the
// point a receipt could appear.

// RecordPushTicket remembers a ticket so its receipt can be read later. The
// token is stored alongside because that is what gets retired when Expo says
// the device is gone, and by then the caller is long out of scope.
func (db *DB) RecordPushTicket(ticketID, userID, pushToken string) error {
	_, err := db.Exec(
		`INSERT OR REPLACE INTO push_tickets (ticket_id, user_id, push_token, created_at)
		 VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
		ticketID, userID, pushToken,
	)
	return err
}

// DuePushTickets returns tickets old enough that Expo should have a receipt.
// Expo does not produce one instantly, so asking too early just burns a request
// and leaves the row for next time.
func (db *DB) DuePushTickets(minAge time.Duration, limit int) ([]push.PushTicket, error) {
	rows, err := db.Query(
		`SELECT ticket_id, user_id, push_token FROM push_tickets
		 WHERE created_at <= datetime('now', ?)
		 ORDER BY created_at LIMIT ?`,
		fmt.Sprintf("-%d seconds", int(minAge.Seconds())), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []push.PushTicket
	for rows.Next() {
		var t push.PushTicket
		if err := rows.Scan(&t.TicketID, &t.UserID, &t.PushToken); err != nil {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeletePushTickets drops tickets that have been answered.
func (db *DB) DeletePushTickets(ticketIDs []string) error {
	for _, id := range ticketIDs {
		if _, err := db.Exec("DELETE FROM push_tickets WHERE ticket_id = ?", id); err != nil {
			return err
		}
	}
	return nil
}

// CleanupStalePushTickets drops tickets Expo never answered. Expo keeps
// receipts for about 24 hours, so anything older than that will never be
// answered and would otherwise be retried forever.
func (db *DB) CleanupStalePushTickets() {
	if _, err := db.Exec(
		"DELETE FROM push_tickets WHERE created_at < datetime('now', '-2 days')",
	); err != nil {
		log.Printf("[push] cleanup stale tickets: %v", err)
	}
}

// DeletePushToken retires a token Expo has reported as permanently unusable.
//
// Deleted by TOKEN and not by user, deliberately. The same physical device
// registers under every identity the holder has used on it, so one dead token
// can sit on several user rows; retiring only the one that happened to be
// pushed would leave the others to fail exactly the same way tomorrow.
func (db *DB) DeletePushToken(pushToken string) error {
	res, err := db.Exec("DELETE FROM push_tokens WHERE push_token = ?", pushToken)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("[push] retired a dead token from %d registration(s)", n)
	}
	return nil
}

// addPushTokenColumn adds a column to push_tokens when it is missing.
func addPushTokenColumn(db *sql.DB, name, def string) error {
	rows, err := db.Query("PRAGMA table_info(push_tokens)")
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var colName, ctype string
		var dfltValue *string
		if err := rows.Scan(&cid, &colName, &ctype, &notnull, &dfltValue, &pk); err != nil {
			rows.Close()
			return err
		}
		if colName == name {
			found = true
		}
	}
	rows.Close()
	if found {
		return nil
	}
	_, err = db.Exec("ALTER TABLE push_tokens ADD COLUMN " + name + " " + def)
	return err
}
