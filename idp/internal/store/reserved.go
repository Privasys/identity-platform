// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package store

import (
	"errors"
	"strings"
)

// reservedPrefix starts the user handles enclaves issue themselves for their
// own passkey sign-ins. They rely on no privasys.id subject ever starting with
// it, so privasys.id never creates or accepts an account id that does, in any
// case.
const reservedPrefix = "fido2:"

// ErrReservedAccountID refuses an account id with the reserved prefix.
var ErrReservedAccountID = errors.New("account id uses a reserved prefix")

// ReservedAccountID reports whether id starts with the reserved prefix.
func ReservedAccountID(id string) bool {
	return len(id) >= len(reservedPrefix) && strings.EqualFold(id[:len(reservedPrefix)], reservedPrefix)
}
