// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Privasys/idp/internal/adminauth"
	"github.com/Privasys/idp/internal/serviceaccount"
	"github.com/Privasys/idp/internal/store"
)

// keyOverlap is how long the key before a new one is still accepted, so that
// the service can change over without a gap.
const keyOverlap = time.Hour

var audienceName = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,99}$`)

func cleanAudiences(in []string) ([]string, error) {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 || len(out) > 10 {
		return nil, errors.New("one to ten audiences are required")
	}
	for _, a := range out {
		if !audienceName.MatchString(a) {
			return nil, errors.New("an audience is lowercase letters, digits and :._-")
		}
	}
	return out, nil
}

func decodeStrict(r *http.Request, into any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 32*1024))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

func serviceAccountError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrServiceAccountUnknown):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrServiceAccountKeyUsed), errors.Is(err, store.ErrServiceAccountManager):
		writeError(w, http.StatusConflict, err.Error())
	default:
		log.Printf("admin/service-accounts: %v", err)
		writeError(w, http.StatusInternalServerError, "the service account could not be changed")
	}
}

// HandleListServiceAccounts handles GET /admin/service-accounts.
func HandleListServiceAccounts(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		all, err := db.ServiceAccounts()
		if err != nil {
			serviceAccountError(w, err)
			return
		}
		out := make([]map[string]any, 0, len(all))
		for _, a := range all {
			roles, err := db.GetRoles(a.ID)
			if err != nil {
				serviceAccountError(w, err)
				return
			}
			e := map[string]any{
				"account_id": a.ID, "display_name": a.Name, "key_id": a.KeyID,
				"audiences": a.Audiences, "long_lived": a.LongLived, "roles": append([]string{}, roles...), "created_at": a.CreatedAt.Unix(),
			}
			if a.PrevKeyID != "" && time.Now().Before(a.PrevUntil) {
				e["previous_key_id"], e["previous_key_until"] = a.PrevKeyID, a.PrevUntil.Unix()
			}
			out = append(out, e)
		}
		writeJSON(w, http.StatusOK, map[string]any{"service_accounts": out})
	}
}

// HandleCreateServiceAccount handles POST /admin/service-accounts. The private
// key is made where it is used; only the public one comes here.
//
//	{"display_name": "…", "public_key": "-----BEGIN PUBLIC KEY-----…", "audiences": ["…"]}
//	-> 201 {"account_id", "key_id"}
func HandleCreateServiceAccount(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			DisplayName string   `json:"display_name"`
			PublicKey   string   `json:"public_key"`
			Audiences   []string `json:"audiences"`
		}
		if err := decodeStrict(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if req.DisplayName = strings.TrimSpace(req.DisplayName); req.DisplayName == "" || len(req.DisplayName) > 100 {
			writeError(w, http.StatusBadRequest, "display_name is required")
			return
		}
		audiences, err := cleanAudiences(req.Audiences)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		key, err := serviceaccount.ParseKey(req.PublicKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			serviceAccountError(w, err)
			return
		}
		id := hex.EncodeToString(idBytes)
		if err := db.AddServiceAccount(id, req.DisplayName, key.ID, key.PEM, audiences); err != nil {
			serviceAccountError(w, err)
			return
		}
		adminauth.Created(r.Context(), id)
		log.Printf("admin: created service account %s (%s), key %s", id, req.DisplayName, key.ID)
		writeJSON(w, http.StatusCreated, map[string]string{"account_id": id, "key_id": key.ID})
	}
}

// HandleSetServiceAccountKey handles POST /admin/service-accounts/{id}/key: a
// new key for the same account. The old one is accepted for an hour more, or
// not at all with end_old_now. With the key the account has already,
// end_old_now ends the one before it.
//
//	{"public_key": "-----BEGIN PUBLIC KEY-----…", "end_old_now": false}
//	-> 200 {"key_id", "old_key_until"}   (old_key_until is 0 when it is over)
func HandleSetServiceAccountKey(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			PublicKey string `json:"public_key"`
			EndOldNow bool   `json:"end_old_now"`
		}
		if err := decodeStrict(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		key, err := serviceaccount.ParseKey(req.PublicKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var until time.Time
		var stated int64
		if !req.EndOldNow {
			until = time.Now().Add(keyOverlap).UTC()
			stated = until.Unix()
		}
		id := r.PathValue("id")
		keyID, err := db.SetServiceAccountKey(id, key.ID, key.PEM, until)
		if err != nil {
			serviceAccountError(w, err)
			return
		}
		log.Printf("admin: service account %s has the key %s, the one before until %d", id, keyID, stated)
		writeJSON(w, http.StatusOK, map[string]any{"key_id": keyID, "old_key_until": stated})
	}
}

// HandleSetServiceAccountAudiences handles
// POST /admin/service-accounts/{id}/audiences {"audiences": ["…"]}.
func HandleSetServiceAccountAudiences(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			Audiences []string `json:"audiences"`
		}
		if err := decodeStrict(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		audiences, err := cleanAudiences(req.Audiences)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		id := r.PathValue("id")
		if err := db.SetServiceAccountAudiences(id, audiences); err != nil {
			serviceAccountError(w, err)
			return
		}
		log.Printf("admin: service account %s may ask for %v", id, audiences)
		writeJSON(w, http.StatusOK, map[string]any{"audiences": audiences})
	}
}

// HandleSetServiceAccountLongLived handles
// POST /admin/service-accounts/{id}/long-lived {"long_lived": true|false}.
// A marked account's attestation-server tokens last years instead of minutes:
// only for a static verifier bearer, never for an account that hands tokens on.
func HandleSetServiceAccountLongLived(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			LongLived *bool `json:"long_lived"`
		}
		if err := decodeStrict(r, &req); err != nil || req.LongLived == nil {
			writeError(w, http.StatusBadRequest, "long_lived is required")
			return
		}
		id := r.PathValue("id")
		if err := db.SetServiceAccountLongLived(id, *req.LongLived); err != nil {
			serviceAccountError(w, err)
			return
		}
		log.Printf("admin: service account %s long-lived %v", id, *req.LongLived)
		writeJSON(w, http.StatusOK, map[string]any{"long_lived": *req.LongLived})
	}
}

// HandleDeleteServiceAccount handles DELETE /admin/service-accounts/{id}. An
// account with a manager or admin role needs {"with_manager_role": true}.
func HandleDeleteServiceAccount(db *store.DB, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			WithManagerRole bool `json:"with_manager_role"`
		}
		if err := decodeStrict(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		id := r.PathValue("id")
		if err := db.DeleteServiceAccount(id, req.WithManagerRole); err != nil {
			serviceAccountError(w, err)
			return
		}
		log.Printf("admin: deleted service account %s", id)
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}
