// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/caller"
	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/voucher"
)

// RequestPath is the route that states a pending sign-in request. It is for
// the wallet and our own services, so no page may read it: main.go keeps it
// out of the CORS answer.
const RequestPath = "/session/request"

// RequestFacts is what a sign-in request asks for and where it came from, as
// this server saw it.
type RequestFacts struct {
	Page         string // origin of the page, when it is one of the client's
	UserAgent    string // free text of the caller
	Address      string
	Device       bool   // RFC 8628: no page, a device polls for the result
	AgentName    string // of a device request: a label the caller chose
	Requirements map[string]AttributeRequirement
	Vouchers     []voucher.MintedVoucher
	// Sealed is nil when the caller did not say which apps it approves: a
	// frame from before it did. The wallet then reads the descriptor.
	Sealed *SealedRequest
	// DeviceDisplay is what the wallet shows for a device request, and what
	// its passkey challenge commits to (device_display.go).
	DeviceDisplay *DeviceDisplay
	// Insights is what the wallet shows for a usage-insights sign-in: the
	// app's registered name and the host the sign-in returns to (signin.go).
	Insights *InsightsDisplay
}

// SealedRequest is the attested apps a page asks the person to approve within
// the sign-in, and what goes with it. The page chooses them.
type SealedRequest struct {
	Apps   []string      `json:"apps"`
	SDKPub string        `json:"sdk_pub,omitempty"`
	Spend  *SpendRequest `json:"spend,omitempty"`
}

// SpendRequest asks for a spending consent, with a monthly cap in credits or
// without one.
type SpendRequest struct {
	Cap *int64 `json:"cap,omitempty"`
}

const (
	maxSealedApps = 16
	maxUserAgent  = 300
)

// appHost is what the frame and the wallet take for an app's host.
var appHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)

// parseSealedRequest reads app_hosts (space-separated), sdk_pub (base64url,
// SEC1 uncompressed P-256) and spend ("" or the cap) of /authorize. A caller
// that approves no app sends app_hosts empty.
func parseSealedRequest(q url.Values) (*SealedRequest, error) {
	if !q.Has("app_hosts") {
		if q.Has("sdk_pub") || q.Has("spend") {
			return nil, errors.New("sdk_pub and spend need app_hosts")
		}
		return nil, nil
	}
	s := &SealedRequest{Apps: strings.Fields(q.Get("app_hosts"))}
	if len(s.Apps) > maxSealedApps {
		return nil, errors.New("too many app_hosts")
	}
	for _, h := range s.Apps {
		if len(h) > 253 || !appHost.MatchString(h) {
			return nil, errors.New("app_hosts holds something that is no host")
		}
	}
	s.SDKPub = q.Get("sdk_pub")
	if len(s.Apps) == 0 {
		if s.SDKPub != "" || q.Has("spend") {
			return nil, errors.New("sdk_pub and spend need an app")
		}
		return s, nil
	}
	if key, err := base64.RawURLEncoding.DecodeString(s.SDKPub); err != nil || len(key) != 65 || key[0] != 4 {
		return nil, errors.New("sdk_pub must be an uncompressed P-256 key, base64url")
	}
	if q.Has("spend") {
		s.Spend = &SpendRequest{}
		if raw := q.Get("spend"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				return nil, errors.New("spend must be a number of credits")
			}
			s.Spend.Cap = &n
		}
	}
	return s, nil
}

// statedPage is the origin a request names for its page, when it is one of the
// client's or this server's own, and "" otherwise.
func statedPage(client *clients.Client, page, issuerURL string) string {
	origin := clients.NormaliseOrigin(page)
	if strings.IndexFunc(origin, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
		return ""
	}
	if origin != clients.NormaliseOrigin(issuerURL) && !client.AcceptsOrigin(origin) {
		return ""
	}
	return origin
}

// callerAgent is the caller's User-Agent, cut to printable ASCII.
func callerAgent(r *http.Request) string {
	ua := strings.Map(func(c rune) rune {
		if c < 0x20 || c >= 0x7f {
			return -1
		}
		return c
	}, r.UserAgent())
	return ua[:min(len(ua), maxUserAgent)]
}

// Pending returns a copy of a session nobody has completed yet.
func (ss *SessionStore) Pending(id string) (AuthSession, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.sessions[id]
	if !ok || s.Authenticated || time.Now().After(s.ExpiresAt) {
		return AuthSession{}, false
	}
	return *s, true
}

// HandleSessionRequest states a pending sign-in request.
//
//	GET /session/request?session_id=<id>
//
// The id is random and known only to the browser, the wallet it was shown or
// sent to, and the relay between them. 404 means that the request is unknown,
// over or already answered.
func HandleSessionRequest(reg *clients.Registry, ss *SessionStore) http.HandlerFunc {
	limit := newCallerLimit(requestsPerMinute)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !limit.allow(caller.Address(r)) {
			w.Header().Set("Retry-After", "60")
			errorResponse(w, http.StatusTooManyRequests, "slow_down", "Too many requests")
			return
		}
		s, ok := ss.Pending(r.URL.Query().Get("session_id"))
		if !ok {
			errorResponse(w, http.StatusNotFound, "invalid_request", "The request is not known, or it is over")
			return
		}
		// A sign-in sent to an identity's phones is read only by one of them
		// (notify.go); to anyone else it is unknown.
		notifiedUser, relay, notified := ss.notified(s.SessionID)
		if notified && (reachStore == nil || !provenTarget(r, reachStore, notifiedUser, s.SessionID, time.Now())) {
			errorResponse(w, http.StatusNotFound, "invalid_request", "The request is not known, or it is over")
			return
		}
		client, err := reg.Get(s.ClientID)
		if err != nil {
			errorResponse(w, http.StatusNotFound, "invalid_request", "The request is not known, or it is over")
			return
		}
		out := map[string]any{
			"session_id":  s.SessionID,
			"client_id":   s.ClientID,
			"client_name": client.ClientName,
			"page":        s.Facts.Page,
			"user_agent":  s.Facts.UserAgent,
			"ip":          s.Facts.Address,
			"created_at":  s.CreatedAt.Unix(),
			"expires_at":  s.ExpiresAt.Unix(),
			"relays":      client.RelayURLs(),
			// Always present, so that nothing asked for is told from not said.
			"requested_attributes":   append([]string{}, s.RequestedKeys...),
			"attribute_requirements": s.Facts.Requirements,
			"disclosure_vouchers":    append([]voucher.MintedVoucher{}, s.Facts.Vouchers...),
			"acr_values":             s.ACRValues,
			"privacy_policy_url":     client.PrivacyPolicyURL,
		}
		// A site with no registered client: the card shows its domain large,
		// the full host beneath, "Not registered with Privasys", and for
		// localhost "Development site on this computer" (clients/origin.go).
		if site, ok := clients.SiteOf(client); ok {
			out["origin_site"] = site
		}
		if s.Facts.Requirements == nil {
			out["attribute_requirements"] = map[string]AttributeRequirement{}
		}
		if s.Facts.Device {
			out["device"] = true
			out["agent_name"] = s.Facts.AgentName
			// What the card shows for a device request; the passkey
			// challenge commits to it (device_display.go). The client name
			// in the digest is the one above.
			if d := s.Facts.DeviceDisplay; d != nil {
				out["client_name"] = d.ClientName // as the digest has it
				out["user_code"] = d.UserCode
				out["platform"] = d.Platform
				out["started_from"] = map[string]string{"ip": d.StartedIP}
				out["access"] = d.Access
			}
		}
		if s.Facts.Sealed != nil {
			out["sealed"] = s.Facts.Sealed
		}
		// A notified sign-in: the relay the browser waits on.
		if notified {
			out["relay"] = relay
		}
		// A usage-insights sign-in: "See usage of <app_name>, returning to
		// <return_host>", from the app's registration.
		if s.Facts.Insights != nil {
			out["insights"] = s.Facts.Insights
		}
		// The F5 presentation request (f5.go), when the sign-in has one.
		if pr := presentationRequest(&s); pr != nil {
			out["presentation_request"] = pr
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

// requestsPerMinute leaves room for the relay, which asks for every sign-in it
// sends, and for many wallets behind one address. The ids cannot be guessed:
// the limit is about load.
const requestsPerMinute = 1200

// callerLimit counts requests per address and minute.
type callerLimit struct {
	max    int
	mu     sync.Mutex
	minute int64
	seen   map[string]int
	now    func() time.Time
}

func newCallerLimit(max int) *callerLimit {
	return &callerLimit{max: max, seen: map[string]int{}, now: time.Now}
}

func (l *callerLimit) allow(address string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := l.now().Unix() / 60; m != l.minute {
		l.minute, l.seen = m, map[string]int{}
	}
	l.seen[address]++
	return l.seen[address] <= l.max
}
