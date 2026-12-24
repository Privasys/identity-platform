// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

// The owner-binding statement (plans/align-idp-clients.md, Drive item ii).
//
// A site whose own subjects differ from the account still keeps vault keys
// owned by the account. When such a site creates a person's key, it needs to
// know which account stands behind the signed-in subject, and only the IdP
// can say. This statement says it, once, for the signed-in person only: the
// site's subject (app_sub) belongs to that account, for one app, for five
// minutes, with a one-use id the site records.
//
// It can never pass as a token: its JOSE typ is OwnerBindingTyp, it carries no
// "sub" and no "typ" claim, and its audience is OwnerBindingAudiencePrefix plus
// the app, which no access-token verifier accepts (they require the claim typ
// at+jwt and the default header).

const (
	// OwnerBindingTyp is the statement's JOSE typ header.
	OwnerBindingTyp = "owner-binding+jwt"
	// OwnerBindingPurpose is its purpose claim.
	OwnerBindingPurpose = "privasys-owner-binding/v1"
	// OwnerBindingAudiencePrefix starts its audience: "...app:<32 hex>".
	OwnerBindingAudiencePrefix = "privasys-owner-binding:app:"
	// OwnerBindingControlPlaneAudience is the audience of the statement made
	// out to the control plane: it accepts it on data-keys/grant only, in place
	// of a platform token, to create the person's key for account.
	OwnerBindingControlPlaneAudience = "privasys-owner-binding:control-plane"
	// OwnerBindingControlPlanePurpose is that statement's purpose claim.
	OwnerBindingControlPlanePurpose = "data-key-grant"
	// OwnerBindingTTL is its lifetime.
	OwnerBindingTTL = 300 * time.Second
)

// OwnerBinding is what a statement binds.
type OwnerBinding struct {
	AppID   string // the app, 32 lowercase hex
	AppSub  string // the person's subject at the site
	Account string // the account behind it
	// ForControlPlane makes the statement out to the control plane
	// (OwnerBindingControlPlaneAudience, with the app and the session in
	// claims of their own) instead of to the site.
	ForControlPlane bool
	SID             string // the session, for the control plane's ended-session check
}

// IssueOwnerBinding signs an owner-binding statement and returns it with its
// one-use id.
func (iss *Issuer) IssueOwnerBinding(b OwnerBinding) (statement, jti string, err error) {
	if b.AppID == "" || b.AppSub == "" || b.Account == "" || b.AppSub == b.Account {
		return "", "", errors.New("owner binding: app, subject and account are required, and the subject is not the account")
	}
	if b.ForControlPlane && b.SID == "" {
		return "", "", errors.New("owner binding: a statement for the control plane names its session")
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", "", err
	}
	jti = hex.EncodeToString(id)
	now := time.Now()
	claims := map[string]interface{}{
		"iss":     iss.issuerURL,
		"aud":     OwnerBindingAudiencePrefix + b.AppID,
		"purpose": OwnerBindingPurpose,
		"app_sub": b.AppSub,
		"account": b.Account,
		"jti":     jti,
		"iat":     now.Unix(),
		"exp":     now.Add(OwnerBindingTTL).Unix(),
	}
	if b.ForControlPlane {
		claims["aud"] = OwnerBindingControlPlaneAudience
		claims["purpose"] = OwnerBindingControlPlanePurpose
		claims["app_id"] = b.AppID
		claims["sid"] = b.SID
	}
	statement, err = iss.signTyp(claims, OwnerBindingTyp)
	return statement, jti, err
}
