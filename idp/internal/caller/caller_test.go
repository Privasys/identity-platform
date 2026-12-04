// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package caller

import (
	"net/http/httptest"
	"testing"
)

func TestTheAddressIsTheOneOurProxySaw(t *testing.T) {
	for _, c := range []struct {
		fwd    []string
		remote string
		want   string
	}{
		{[]string{"203.0.113.7"}, "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4", "203.0.113.7"}, "127.0.0.1:1", "203.0.113.7"},
		{[]string{"1.2.3.4, 2001:DB8::1"}, "127.0.0.1:1", "2001:db8::1"},
		{nil, "198.51.100.2:443", "198.51.100.2"},
		{[]string{"<b>not an address</b>"}, "127.0.0.1:1", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header["X-Forwarded-For"] = c.fwd
		if got := Address(r); got != c.want {
			t.Errorf("%v from %s: %q, want %q", c.fwd, c.remote, got, c.want)
		}
	}
}
