// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package adminauth guards the operator's routes and keeps a record of every
// call to them.
package adminauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
)

// MinToken is the shortest admin token the service starts with.
const MinToken = 32

// CheckToken refuses a token the service must not start with.
func CheckToken(token string) error {
	if len(token) < MinToken {
		return fmt.Errorf("the admin token has %d characters, at least %d are needed", len(token), MinToken)
	}
	return nil
}

// Allowed reports whether a request carries the admin token. Without one
// configured nobody does.
func Allowed(r *http.Request, token string) bool {
	given, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return false
	}
	a, b := sha256.Sum256([]byte(given)), sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
