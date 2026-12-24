// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// Per-app subjects.
//
// The IdP used to put the account id itself in "sub" for every client, and
// every site using the Auth SDK signs in under the same relying party, so all
// of them saw the same identifier for one person and could match their
// records. Now every client sees its own subject for a person:
//
//	sub = base64url( HMAC-SHA256(key, "privasys-subject/v1" ‖ 0 ‖ client_id ‖ 0 ‖ user_id) )
//
// with key = DeriveSecret("pairwise-subject"). Two clients' subjects for one
// person are unrelated to anyone without the key. Apps that need something of
// the holder's in another service get a capability the wallet mints, never a
// shared identifier.
//
// The parameter is called "sector" because a LEGACY mode remains: an empty
// sector is the account id itself, kept only for Privasys's first-party
// clients until their cross-app dependencies have moved to capabilities.
//
// The derivation is ONE-WAY and the IdP keeps NO map from a subject back to
// an account. Where a flow must act on a subject an app hands back, it goes
// through a row the holder made for that app and can end (the session a
// token names by `sid`, a spend consent, a relationship row): never through
// the subject itself. A reversible subject was considered and rejected: a
// leaked key would have turned every subject ever issued into the account
// behind it.

// Two roots (plans/idp-derivation-root-replacement.md, 2026-12-24). The
// clients that had their own subjects before the subject root existed keep
// the derivation root's (DeriveSecret, label v1), so nothing they hold
// changed. Every client given its own sector since then is on the subject
// root (subject_root.go, label v2). The registry tells which by the sector
// it hands out: SectorOnSubjectRoot marks the second; anything else that
// starts with the marker byte is refused.
//
//	v2: sub = base64url( HMAC-SHA256(key2, "privasys-subject/v2" ‖ 0 ‖ client_id ‖ 0 ‖ user_id) )
//
// with key2 = HKDF(subject root, "privasys-idp/pairwise-subject/v2").

// sectorMarker starts every sector string that is not a plain v1 sector. A
// client id can never contain it (clients refuses control characters).
const sectorMarker = "\x00"

// sectorV2Prefix marks a sector on the subject root.
const sectorV2Prefix = sectorMarker + "v2" + sectorMarker

// SectorOnSubjectRoot is the sector string of a client on the subject root.
func SectorOnSubjectRoot(sector string) string {
	if sector == "" {
		return ""
	}
	return sectorV2Prefix + sector
}

// UnusableSector is the sector string of a client whose root is not one
// this IdP knows: SubjectFor gives no subject for it.
const UnusableSector = sectorMarker + "unusable" + sectorMarker

const subjectDomainV2 = "privasys-subject/v2"

// ClaimSubjectAsIssued holds the token's original "sub" after
// VerifyAccessToken has resolved "sub" to the account.
const ClaimSubjectAsIssued = "privasys_sub_as_issued"

// ClaimPrivasysAccount names the account on a platform-audience token, where
// the subject may be a client's own; VerifyAccessToken uses it when the token
// names no session.
const ClaimPrivasysAccount = "privasys_account"

const subjectDomain = "privasys-subject/v1"

// AccountResolver names the account behind a live session, or ok=false when
// the session is unknown, expired or revoked. The sessions store implements
// it; VerifyAccessToken resolves a token's subject to its account through it.
type AccountResolver func(sid string) (userID string, ok bool)

// SetAccountResolver wires the sessions store. Without one, a token's subject
// is taken as the account unless it carries privasys_account.
func (iss *Issuer) SetAccountResolver(f AccountResolver) { iss.accountOf = f }

// SubjectFor returns the subject a client in `sector` sees for an account.
// Pure: nothing is stored.
//
// It gives "" when it cannot derive one: a client on the subject root while
// none is loaded, or a sector it does not know. The token signer refuses an
// empty subject, so such a sign-in gets no token (never the account id).
func (iss *Issuer) SubjectFor(userID, sector string) string {
	if userID == "" {
		return ""
	}
	if sector == "" {
		return userID
	}
	if rest, ok := strings.CutPrefix(sector, sectorV2Prefix); ok {
		if iss.subjectRoot == nil || rest == "" || strings.HasPrefix(rest, sectorMarker) {
			return ""
		}
		return subjectMAC(DeriveSecretFrom(iss.subjectRoot, "pairwise-subject/v2"), subjectDomainV2, rest, userID)
	}
	if strings.HasPrefix(sector, sectorMarker) {
		return ""
	}
	return subjectMAC(iss.DeriveSecret("pairwise-subject"), subjectDomain, sector, userID)
}

func subjectMAC(key []byte, domain, sector, userID string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain))
	mac.Write([]byte{0})
	mac.Write([]byte(sector))
	mac.Write([]byte{0})
	mac.Write([]byte(userID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
