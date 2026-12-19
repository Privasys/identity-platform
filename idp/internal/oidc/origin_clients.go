// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Privasys/idp/internal/clients"
)

// Origin clients (clients/origin.go, plans/origin-clients.md) start a sign-in
// only through the sign-in frame, for the exact origin their id names, and
// ask for nothing that needs an account.

const (
	// originSignInsPerMinute is per origin client.
	originSignInsPerMinute = 60
	// originSignInsAll caps every origin client's sign-ins together.
	originSignInsAll    = 3000
	originSignInsWindow = 10 * time.Minute
	// originNotifiesPerMinute is per origin client, on /session/notify.
	originNotifiesPerMinute = 60
)

var (
	originSignIns   = newCallerLimit(originSignInsPerMinute)
	originAll       = newWindowLimit(originSignInsAll, originSignInsWindow)
	originNotifies  = newCallerLimit(originNotifiesPerMinute)
	errOriginLimit  = errors.New("too many sign-ins for this site; try again shortly")
	errOriginFrame  = errors.New("a site with no registered client signs in through the Privasys sign-in frame only")
	errOriginPage   = errors.New("this page is not the site its client_id names")
	errOriginNeeds  = errors.New("approving apps, spending and priced attributes need a registered client")
	errOriginIssuer = errors.New("privasys.id's own pages use their registered clients")
)

// originClientMayStart checks an /authorize for an origin client: no
// redirect, no response mode but the frame's own (json), the frame's flow, the frame's parent origin exactly the one the id
// names, nothing that needs an account, and the limits.
func originClientMayStart(r *http.Request, client *clients.Client, redirectURI, issuerURL string, q url.Values) (int, error) {
	// The frame asks for its code as JSON (response_mode=json); any other
	// response mode would deliver it somewhere else.
	if rm, ok := q["response_mode"]; redirectURI != "" || (ok && (len(rm) != 1 || rm[0] != "json")) || !frameFlow(r, redirectURI, issuerURL) {
		return http.StatusBadRequest, errOriginFrame
	}
	parent := q.Get("parent_origin")
	if len(client.AllowedOrigins) != 1 || parent != client.AllowedOrigins[0] {
		return http.StatusForbidden, errOriginPage
	}
	if clients.NormaliseOrigin(parent) == clients.NormaliseOrigin(issuerURL) {
		return http.StatusForbidden, errOriginIssuer
	}
	if q.Has("app_hosts") || q.Has("sdk_pub") || q.Has("spend") || q.Get("billing_grant") != "" {
		return http.StatusBadRequest, errOriginNeeds
	}
	if !originSignIns.allow(client.ClientID) || !originAll.allow("all") {
		return http.StatusTooManyRequests, errOriginLimit
	}
	return 0, nil
}
