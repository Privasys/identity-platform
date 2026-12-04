// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package config

import "testing"

func TestAddr(t *testing.T) {
	t.Setenv("BROKER_PORT", "")
	for host, want := range map[string]string{"": ":8090", "127.0.0.1": "127.0.0.1:8090", "::1": "[::1]:8090"} {
		t.Setenv("BROKER_HOST", host)
		if got := Load().Addr(); got != want {
			t.Errorf("BROKER_HOST=%q: %q, want %q", host, got, want)
		}
	}
}
