// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

import (
	"errors"
	"regexp"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// roleAppID is an app id as the app-scoped roles write it.
var roleAppID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// appOwnerClaim is the app_owner claim (tokens.ClaimAppOwner) of the token for
// one approval: the app's id when the approval is of that app's policy and the
// account holds <audience>:app:<app id>:owner now, else "".
//
// It is asked as the token is issued, of the role store and with the token's
// own audience, so it says what is true then and on that platform. operation
// and handle are those recorded when the approval was requested. An error
// means the answer is not known: the caller issues no token, so a token
// without the claim always says "not an owner".
func (h *Handler) appOwnerClaim(account, audience, operation, handle string) (string, error) {
	if operation != string(vaultbinding.BindAppPolicy) {
		return "", nil
	}
	m := appPolicyHandle.FindStringSubmatch(handle)
	if m == nil {
		return "", errors.New("an app_policy approval without an app's policy handle")
	}
	// No role is written for an id of another form.
	if !roleAppID.MatchString(m[1]) {
		return "", nil
	}
	owner, err := h.hasRole(account, audience+":app:"+m[1]+":owner")
	if err != nil || !owner {
		return "", err
	}
	return m[1], nil
}
