// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"net/netip"
	"regexp"
	"sync"
	"time"
)

// A new account's id comes from the wallet (its seed derives it, so a restored
// wallet signs back in as the same identity), or from this server when the
// wallet sends none. Both of the wallet's forms are 43 characters of base64url:
// a per-site handle is base64url of 32 bytes (identities.ts
// deriveIdentityHandle), and the canonical id is base64url of its own 32-hex
// text (privasys-id.ts). This server's form is 32 lowercase hex
// (generateUserID). A new account takes nothing else, so no id carries
// control, invisible or look-alike characters. Existing accounts keep whatever
// id they have, provider sign-ins included.
var newAccountID = regexp.MustCompile(`^(?:[0-9a-f]{32}|[A-Za-z0-9_-]{43})$`)

// ValidNewAccountID reports whether id may name a new account.
func ValidNewAccountID(id string) bool { return newAccountID.MatchString(id) }

// DefaultNewAccountsPerHour is the per-caller limit when none is configured
// (IDP_NEW_ACCOUNTS_PER_HOUR).
const DefaultNewAccountsPerHour = 30

// newAccountLimit counts new accounts per caller address in a fixed hour.
// Each lookalike account someone registers to imitate a colleague costs one,
// so the limit slows any search for a matching fingerprint (accountfp).
type newAccountLimit struct {
	max  int
	mu   sync.Mutex
	hour int64
	seen map[string]int
	now  func() time.Time
}

func newNewAccountLimit(max int) *newAccountLimit {
	if max <= 0 {
		max = DefaultNewAccountsPerHour
	}
	return &newAccountLimit{max: max, seen: map[string]int{}, now: time.Now}
}

func (l *newAccountLimit) allow(address string) bool {
	b := addressBucket(address)
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.now().Unix() / 3600; h != l.hour {
		l.hour, l.seen = h, map[string]int{}
	}
	if l.seen[b] >= l.max {
		return false
	}
	l.seen[b]++
	return true
}

// addressBucket is what the limit counts by: an IPv4 address, or an IPv6
// address's /64, which one caller usually holds whole and can rotate through
// for free. Anything that does not parse counts as itself.
func addressBucket(address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	p, err := ip.Prefix(64)
	if err != nil {
		return address
	}
	return p.String()
}

// SetNewAccountLimit sets how many new accounts one caller address may start
// per hour (DefaultNewAccountsPerHour when perHour is 0 or less).
func (h *Handler) SetNewAccountLimit(perHour int) { h.newAccounts = newNewAccountLimit(perHour) }

// defaultNewAccounts serves a Handler on which SetNewAccountLimit was never
// called (tests, tools): the default limit, shared.
var defaultNewAccounts = newNewAccountLimit(DefaultNewAccountsPerHour)
