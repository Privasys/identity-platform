// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"testing"

	"github.com/Privasys/idp/internal/clients"
	"github.com/Privasys/idp/internal/sessions"
	"github.com/Privasys/idp/internal/spend"
)

// The registry gives the shared sector (the account) only to the pseudo-
// clients it names; every other unknown id gets no subject. Its names must be
// the ones the sessions and spend packages use, or those sessions would stop
// getting tokens (or, the other way, a renamed one would be refused).
func TestPseudoClientNamesMatch(t *testing.T) {
	for _, c := range []struct{ registry, owner string }{
		{clients.PseudoClientAPIKey, sessions.APIKeyClientID},
		{clients.PseudoClientAppKey, sessions.AppKeyClientID},
		{clients.PseudoClientWalletTool, sessions.WalletToolClientID},
		{clients.PseudoClientSpendPrefix, spend.SessionClientPrefix},
	} {
		if c.registry != c.owner {
			t.Errorf("registry names %q, its owner %q", c.registry, c.owner)
		}
	}
}
