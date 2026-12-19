// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"strings"

	"github.com/Privasys/idp/internal/attributes"
	"github.com/Privasys/idp/internal/tokens"
)

// A verifiable attribute (the canonical list's "verifiable": email,
// phone_number, address, billing_country) reaches an app only when this
// sign-in verified it, never on the wallet's word. What verifies it:
//
//   - for email, the sign-in's own provider, for the address it asserted
//     (AuthCode.EmailVerified with AuthCode.ProviderEmail);
//   - for email, the Attribute Verifier's disclosure under email_proof,
//     made for this app, subject and sign-in (tokens.AttributeDisclosureProves);
//   - for any of them, the F5 presentation privasys.id accepted at this
//     sign-in (f5.go): the value is the disclosed claim's, and a plain value
//     the wallet also sent is ignored.
//
// Otherwise the attribute is left out: no error, the sign-in succeeds, as if
// the holder had declined it. Every other attribute is released as before.

// verifiable reports whether key is one of the canonical verifiable keys.
func verifiable(key string) bool {
	a, ok := attributes.ByKey[key]
	return ok && a.Verifiable
}

// withPresented is attrs with each verifiable value the presentation disclosed
// put in place of the wallet's plain one. A plain value that differs is logged,
// without either value.
func withPresented(attrs, presented map[string]string, client string) map[string]string {
	out := make(map[string]string, len(attrs)+len(presented))
	maps.Copy(out, attrs)
	for k, v := range presented {
		if !verifiable(k) {
			continue
		}
		if plain, ok := attrs[k]; ok && plain != v {
			log.Printf("token: the wallet's plain %s differs from its presentation (client %s); the presentation's is used", k, client)
		}
		out[k] = v
	}
	return out
}

// sameAddress compares two email addresses: the local part exactly, the
// domain without regard to case.
func sameAddress(a, b string) bool {
	al, ad, ok1 := strings.Cut(strings.TrimSpace(a), "@")
	bl, bd, ok2 := strings.Cut(strings.TrimSpace(b), "@")
	return ok1 && ok2 && al != "" && al == bl && strings.EqualFold(ad, bd)
}

// releaseVerifiable drops from out every verifiable attribute this sign-in did
// not verify. proved checks the Attribute Verifier's email proof for an
// address; it may be nil.
func releaseVerifiable(out map[string]string, ac *AuthCode, proved func(addr string) bool) {
	for k, v := range out {
		if !verifiable(k) {
			continue
		}
		if p, ok := ac.VPValues[k]; ok && p == v {
			continue
		}
		why := "no presentation carried it"
		if _, ok := ac.VPValues[k]; ok {
			why = "the presentation's value differs"
		}
		if k == "email" {
			if ac.EmailVerified && sameAddress(ac.ProviderEmail, v) {
				continue
			}
			if proved != nil && proved(v) {
				continue
			}
			if proved == nil {
				why += ", no email_proof"
			} else {
				why += ", the email_proof does not prove it"
			}
		}
		// Names and reasons only: never a value.
		log.Printf("token: %s withheld from client %s: not verified in this sign-in (%s)", k, ac.ClientID, why)
		delete(out, k)
	}
}

// emailProof checks the Attribute Verifier's email proof the wallet sent with
// this sign-in, for the app subject it is addressed to.
func emailProof(ac *AuthCode, subject string) func(string) bool {
	disclosure := ac.Attributes[emailProofAttribute]
	if disclosure == "" {
		return nil
	}
	return func(addr string) bool {
		return tokens.AttributeDisclosureProves(disclosure,
			tokens.DisclosureFor{Audience: ac.ClientID, Subject: subject, Nonce: ac.SessionID}, "email", addr)
	}
}

// claimStrings renders a presentation's disclosed claims as attribute strings.
// The verifier discloses each attribute as {"value", "method", "source"}
// (container-app-attribute-verifier oid4vci.Attribute). Only a "proven" claim
// verifies anything: the verifier checked evidence, or read the provider's own
// verified verdict. An "observed" one (seen, vouched for by nothing) is left
// out, and any other method refuses the presentation. The value is taken: a
// string as itself, anything else (an address object) in its JSON form.
// The verifier's two methods (container-app-attribute-verifier proof.go).
const (
	methodProven   = "proven"
	methodObserved = "observed"
)

func claimStrings(values map[string]any) (map[string]string, error) {
	out := make(map[string]string, len(values))
	for k, v := range values {
		claim, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("f5: disclosed %s is not an attribute claim", k)
		}
		switch claim["method"] {
		case methodProven:
		case methodObserved:
			continue
		default:
			return nil, fmt.Errorf("f5: disclosed %s has an unknown method", k)
		}
		val, ok := claim["value"]
		if !ok || val == nil {
			return nil, fmt.Errorf("f5: disclosed %s has no value", k)
		}
		if s, ok := val.(string); ok {
			out[k] = s
			continue
		}
		b, err := json.Marshal(val)
		if err != nil {
			return nil, fmt.Errorf("f5: disclosed %s: %w", k, err)
		}
		out[k] = string(b)
	}
	return out, nil
}
