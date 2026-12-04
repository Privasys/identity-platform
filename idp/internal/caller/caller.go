// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package caller says where a request came from.
package caller

import (
	"net"
	"net/http"
	"strings"
)

// Address is the address our own reverse proxy saw: the last hop of
// X-Forwarded-For. What the caller claims stands before it. "" when that is no
// address.
func Address(r *http.Request) string {
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	addr := strings.TrimSpace(hops[len(hops)-1])
	if addr == "" {
		addr = r.RemoteAddr
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return ""
}
