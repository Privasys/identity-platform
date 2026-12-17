// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/tokens"
)

// An approval a page asks for through the SDK (AuthFrame.approve): the sign-in
// frame, privasys.id's own code, begins it with the session's token on behalf
// of the page it serves, and says which page that is. Beyond begin's own
// checks, privasys.id then holds it to that page and its client
// (plans/sdk-app-approvals.md, part B):
//
//   - it comes from privasys.id's own frame, by the browser's Origin and
//     Sec-Fetch-Site. That holds against another site's page in a browser,
//     not against a program that holds the session's token and writes the
//     headers itself: the limits that hold whoever calls are the next three;
//   - the session is a wallet session;
//   - the page is one of the session's client's registered origins;
//   - the handle names an app that client stands for;
//   - one such approval at a time per session.
//
// A caller that holds the owner's token can still call begin without this, as
// it always could; the checks hold the SDK's flow to what it was asked for.

// PageApprovalResolvers are what the checks need from the session store and
// the client registry.
type PageApprovalResolvers struct {
	// ClientOf names the client of a session (by its sid).
	ClientOf func(sid string) (string, bool)
	// OriginOK says whether a page origin is one the client registered.
	OriginOK func(clientID, origin string) bool
	// AppsOf names the attested apps a client stands for.
	AppsOf func(clientID string) []string
}

// SetPageApprovalResolvers wires the page approval checks.
func (h *Handler) SetPageApprovalResolvers(r PageApprovalResolvers) { h.pageApproval = &r }

// pageApprovals holds the sessions with a page approval in flight, until its
// expiry.
type pageApprovals struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (p *pageApprovals) claim(sid string, until time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.until == nil {
		p.until = map[string]time.Time{}
	}
	now := time.Now()
	for k, t := range p.until {
		if now.After(t) {
			delete(p.until, k)
		}
	}
	if t, busy := p.until[sid]; busy && now.Before(t) {
		return false
	}
	p.until[sid] = until
	return true
}

var (
	errPageNotFromFrame = errors.New("an approval for a page is asked for by the sign-in frame")
	errPageNoWallet     = errors.New("an approval for a page needs a wallet session")
	errPageUnknown      = errors.New("this session's client is not known")
	errPageOrigin       = errors.New("the page is not one of this client's")
	errPageNotApp       = errors.New("the key is not one of an app this client stands for")
	errPageBusy         = errors.New("an approval is already in progress for this session")
)

// checkPageApproval applies the checks above. claims are the begin token's,
// already verified; origin is the page the frame serves.
func (h *Handler) checkPageApproval(r *http.Request, claims map[string]any, origin, operation, handle string) (sid string, code int, err error) {
	if !h.fromOwnFrame(r) {
		return "", http.StatusForbidden, errPageNotFromFrame
	}
	if wallet, _ := claims["wallet"].(string); wallet != "true" {
		return "", http.StatusForbidden, errPageNoWallet
	}
	res := h.pageApproval
	sid, _ = claims["sid"].(string)
	if res == nil || res.ClientOf == nil || sid == "" {
		return "", http.StatusForbidden, errPageUnknown
	}
	client, ok := res.ClientOf(sid)
	if !ok || client == "" {
		return "", http.StatusForbidden, errPageUnknown
	}
	if res.OriginOK == nil || origin == "" || !res.OriginOK(client, origin) {
		return "", http.StatusForbidden, errPageOrigin
	}
	app := handleAppID(operation, handle)
	if app == "" || res.AppsOf == nil || !standsFor(res.AppsOf(client), app) {
		return "", http.StatusForbidden, errPageNotApp
	}
	return sid, 0, nil
}

// claimPageApproval takes the session's one page approval slot until the
// approval expires, once every other check has passed.
func (h *Handler) claimPageApproval(sid string, until time.Time) error {
	if !h.pageInFlight.claim(sid, until) {
		return errPageBusy
	}
	return nil
}

// fromOwnFrame: the browser says the request comes from privasys.id's own
// origin (the frame), not from another site's page. A caller that is no
// browser can write both headers; the session, client and app checks are what
// hold it.
func (h *Handler) fromOwnFrame(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		return false
	}
	origin := strings.TrimRight(r.Header.Get("Origin"), "/")
	for _, own := range h.ownOrigins {
		if origin != "" && strings.EqualFold(origin, strings.TrimRight(own, "/")) {
			return true
		}
	}
	return false
}

func standsFor(apps []string, app string) bool {
	for _, a := range apps {
		if sameAppID(a, app) {
			return true
		}
	}
	return false
}

// bearerClaims is bearerSubject's, with the claims.
func bearerClaims(r *http.Request, iss *tokens.Issuer) (map[string]any, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, errors.New("missing bearer token")
	}
	return iss.VerifyPlatformAccessToken(strings.TrimPrefix(auth, "Bearer "))
}
