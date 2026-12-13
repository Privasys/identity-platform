// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package accountfp computes the fingerprint a person sees in place of an
// account id when comparing accounts (the role-grant card, team lists).
//
// Account ids come from the wallet's seed (a restored wallet derives them
// again), so a caller chooses its own. Any part of the raw id shown to a person
// can therefore be matched exactly by someone who registers a lookalike. The
// fingerprint is keyed with a secret only privasys.id holds, so it cannot be
// aimed at offline, and it is scoped: the same person has the same
// fingerprint within one scope (an app's team) and unrelated ones in others, so
// fingerprints shown in two teams do not link a person across them.
//
// Rotating the key changes only what is displayed: nothing is stored or signed
// under it beyond a card's own approval.
package accountfp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
)

// Label is the DeriveSecret label of the key, and the first field of every
// MAC input (with its version).
const Label = "account-display-fingerprint-v1"

// Len is the length of a fingerprint: base32 (lowercase, no padding) of the
// first 30 bytes of a SHA-256 HMAC. 30 bytes fill 48 characters exactly, so
// every character carries 5 bits and the shown ends carry 80 between them.
const Len = 48

const macBytes = 30

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

var shape = regexp.MustCompile(`^[a-z2-7]{48}$`)

// Fingerprinter computes fingerprints with one key.
type Fingerprinter struct{ key []byte }

// New takes the key, from tokens.Issuer.DeriveSecret(Label). The key is never
// logged or returned.
func New(key []byte) *Fingerprinter {
	return &Fingerprinter{key: append([]byte(nil), key...)}
}

// Of is the fingerprint of userID within scope. The fields are length-prefixed
// (u32, big-endian), so no two (scope, user) pairs give the same input.
func (f *Fingerprinter) Of(scope []string, userID string) string {
	mac := hmac.New(sha256.New, f.key)
	field := func(s string) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		mac.Write(n[:])
		mac.Write([]byte(s))
	}
	field(Label)
	field(strconv.Itoa(len(scope)))
	for _, s := range scope {
		field(s)
	}
	field(userID)
	return strings.ToLower(encoding.EncodeToString(mac.Sum(nil)[:macBytes]))
}

// Short is how a fingerprint is shown: its first and last 8 characters (80
// bits), "abcdefgh…stuvwxyz".
func Short(fp string) string {
	if len(fp) < 16 {
		return fp
	}
	return fp[:8] + "…" + fp[len(fp)-8:]
}

// Valid reports whether s has a fingerprint's shape.
func Valid(s string) bool { return shape.MatchString(s) }

// AppTeam is the scope of an app's team on a platform (its audience).
func AppTeam(audience, appID string) []string {
	return []string{"app-team", audience, appID}
}
