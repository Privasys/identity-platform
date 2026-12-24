// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"errors"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Origin clients (plans/origin-clients.md): a page that signs in without a
// registered client signs in as the client "origin:<its origin>". Nothing is
// stored: the client is built from its id. It accepts that origin's pages only,
// has its own subjects (the id is its sector), shows the site's own domain on
// the wallet card, may ask for the free basic attributes only, and is never
// billable. Its result goes only through the sign-in frame (oidc/oidc.go).

// OriginClientPrefix starts every origin client's id.
const OriginClientPrefix = "origin:"

// OriginClientAttributes is what an origin client may ask for: the free,
// basic attributes. Priced and government-backed ones need an account.
var OriginClientAttributes = []string{"email", "name"}

// IsOriginClientID says whether id names an origin client (well formed or not).
func IsOriginClientID(id string) bool { return strings.HasPrefix(id, OriginClientPrefix) }

// CanonicalOrigin is s when s is exactly the browser's ASCII serialisation of
// an origin an origin client may have: https://host[:port], or http:// on
// localhost or 127.0.0.1; lower case; no default port, path, query, fragment
// or credentials. Anything else, including another spelling of an allowed
// origin, is refused: an origin client has one id.
func CanonicalOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("not an origin")
	}
	host := u.Hostname()
	if host == "" || host != strings.ToLower(host) || !isASCII(host) || strings.HasSuffix(host, ".") {
		return "", errors.New("the host must be lower-case ASCII (punycode)")
	}
	loopback := host == "localhost" || host == "127.0.0.1"
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback:
	default:
		return "", errors.New("an origin client must be https, or http on localhost")
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && host != "127.0.0.1" {
		return "", errors.New("an IP address other than 127.0.0.1 cannot be an origin client")
	}
	if p := u.Port(); p != "" {
		if (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") || strings.HasPrefix(p, "0") {
			return "", errors.New("not the browser's form of the origin")
		}
	}
	want := u.Scheme + "://" + u.Host
	if s != want {
		return "", errors.New("not the browser's form of the origin")
	}
	return want, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// originClient builds the client an origin client id names.
func originClient(id string) (*Client, error) {
	origin, err := CanonicalOrigin(strings.TrimPrefix(id, OriginClientPrefix))
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(origin)
	return &Client{
		ClientID:           id,
		ClientName:         u.Host,
		AllowedOrigins:     []string{origin},
		RequiredAttributes: append([]string(nil), OriginClientAttributes...),
		Sector:             id,
		SubjectRoot:        "v2",
		Origin:             true,
	}, nil
}

// OriginSite is what the wallet card shows for an origin client: the
// registrable domain (eTLD+1) large, the full host beneath it, and whether it
// is a development site on the person's own computer.
type OriginSite struct {
	Domain      string `json:"domain"`
	Host        string `json:"host"`
	Development bool   `json:"development"`
}

// SiteOf is the card's view of an origin client; ok is false for any other.
func SiteOf(c *Client) (OriginSite, bool) {
	if c == nil || !c.Origin || len(c.AllowedOrigins) != 1 {
		return OriginSite{}, false
	}
	u, err := url.Parse(c.AllowedOrigins[0])
	if err != nil {
		return OriginSite{}, false
	}
	host := u.Hostname()
	if host == "localhost" || host == "127.0.0.1" {
		return OriginSite{Domain: host, Host: u.Host, Development: true}, true
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		// A host that is itself a public suffix: show it whole.
		domain = host
	}
	return OriginSite{Domain: domain, Host: u.Host}, true
}
