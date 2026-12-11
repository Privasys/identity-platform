// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"errors"
	"testing"
)

// A phrase this server makes is one it could open the holder's backup with:
// it is made only for an account's first passkey, only for a client that does
// not make its own, and never once the switch is set.
func TestServerPhraseAtRegistration(t *testing.T) {
	cases := []struct {
		name                   string
		prior                  int
		err                    error
		clientPhrase, noServer bool
		want                   bool
	}{
		{"first passkey, older client", 0, nil, false, false, true},
		{"first passkey, older client, switch set", 0, nil, false, true, false},
		{"first passkey, wallet makes its own", 0, nil, true, false, false},
		{"another passkey", 1, nil, false, false, false},
		{"count unknown", 0, errors.New("db"), false, false, false},
	}
	for _, c := range cases {
		if got := mintsPhraseAtRegistration(c.prior, c.err, c.clientPhrase, c.noServer); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
