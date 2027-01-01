// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"log"
	"net/http"
)

// LogChange writes one line for each request to a route that changes how an
// account is opened or recovered: the route, the status answered and the
// start of the account's id. Nothing of the request goes in it.
func LogChange(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := &changeWriter{ResponseWriter: w, status: http.StatusOK}
		next(c, r)
		account := "not known"
		if c.account != "" {
			account = c.account[:min(8, len(c.account))] + "…"
		}
		log.Printf("[account] %s: %d, account %s", r.Pattern, c.status, account)
	}
}

// changeWriter remembers the status, and the account once it is proven.
type changeWriter struct {
	http.ResponseWriter
	status  int
	account string
}

func (c *changeWriter) WriteHeader(status int) {
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}

// forAccount names the account a request has proven to act for.
func forAccount(w http.ResponseWriter, userID string) {
	if c, ok := w.(*changeWriter); ok {
		c.account = userID
	}
}
