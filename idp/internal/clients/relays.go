// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Privasys/idp/internal/adminauth"
)

// DefaultRelay is the relay of a client that has none registered.
const DefaultRelay = "wss://relay.privasys.org/relay"

// RelayURLs is the relays this client's sign-ins may go through, never empty.
func (c *Client) RelayURLs() []string {
	if len(c.Relays) == 0 {
		return []string{DefaultRelay}
	}
	return slices.Clone(c.Relays)
}

var (
	relayHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?$`)
	relayPath = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)
)

// SetRelays replaces the relays of a client. The wallet and the frame compare
// a relay with these as text, so only one spelling of each is taken.
func (reg *Registry) SetRelays(clientID string, relays []string) error {
	if len(relays) > 8 {
		return fmt.Errorf("too many relays")
	}
	clean := []string{}
	for _, raw := range relays {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "wss" || !relayHost.MatchString(u.Host) || !relayPath.MatchString(u.Path) ||
			raw != "wss://"+u.Host+u.Path {
			return fmt.Errorf("relay %q must be wss://host/path, lowercase, with nothing after the path", raw)
		}
		if !slices.Contains(clean, raw) {
			clean = append(clean, raw)
		}
	}
	list, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	res, err := reg.db.Exec("UPDATE clients SET relays = ? WHERE client_id = ?", string(list), clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("unknown client %q", clientID)
	}
	return nil
}

// HandleSetRelays sets the relays a client's sign-ins may go through. An empty
// list is our own relay.
//
//	POST /clients/{id}/relays  {"relays": ["wss://relay.example/relay"]}   (admin token)
func HandleSetRelays(reg *Registry, adminToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminauth.Allowed(r, adminToken) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Relays *[]string `json:"relays"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil || req.Relays == nil {
			http.Error(w, `{"error":"a list of relays is required"}`, http.StatusBadRequest)
			return
		}
		clientID := r.PathValue("id")
		if err := reg.SetRelays(clientID, *req.Relays); err != nil {
			http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusBadRequest)
			return
		}
		client, err := reg.Get(clientID)
		if err != nil {
			http.Error(w, `{"error":"client not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": clientID, "relays": client.RelayURLs()})
	}
}
