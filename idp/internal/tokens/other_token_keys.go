// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// Other token keys: how the token key is replaced without a gap.
//
// The file lists PUBLIC keys only. Each is published in the JWKS after the
// IdP's own keys, and a token this IdP issued under one of them still
// verifies here. That is what a replacement needs at both ends:
//
//  1. Announce. The next key's public half goes in the file while the
//     current key still signs, so every verifier that caches the JWKS has
//     the next key before the first token signed with it.
//  2. Switch. The key file is replaced by the next key; the previous key's
//     public half goes in the file, so tokens issued just before the switch
//     stay valid until they expire.
//  3. Retire. Once those tokens have expired, the previous key is taken out
//     of the file, and nothing trusts it any more.
//
// The private half of a key in this file is never needed here, and after
// step 2 the previous key's private half is not on this host as a key file.
// (The derivation root of an IdP older than the root still holds the first
// token key's scalar; see derivation_root.go. It is a signing key for as
// long as that first key is listed here or pinned by a verifier.)

// UseOtherTokenKeys loads the public keys in the PEM file at path and
// returns their key IDs. A key the IdP already publishes (one of its own) is
// skipped, so the same file can stay in place across a
// switch. A missing file is an error: an IdP configured with this file
// depends on it for tokens still in use.
func (iss *Issuer) UseOtherTokenKeys(path string) (kids []string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("other token keys: %w", err)
	}
	var keys []*ecdsa.PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			// A private key has no business in this file: refuse the whole
			// file so that it is noticed and removed.
			return nil, fmt.Errorf("other token keys: %s holds a %q block; only PUBLIC KEY blocks belong there", path, block.Type)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("other token keys: %w", err)
		}
		pub, ok := parsed.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return nil, errors.New("other token keys: only P-256 keys are supported")
		}
		if iss.publishes(pub) || containsKey(keys, pub) {
			continue
		}
		keys = append(keys, pub)
		kids = append(kids, keyIDOf(pub))
	}
	iss.otherTokenKeys = keys
	return kids, nil
}

func containsKey(keys []*ecdsa.PublicKey, pub *ecdsa.PublicKey) bool {
	for _, k := range keys {
		if k.Equal(pub) {
			return true
		}
	}
	return false
}

// tokenKeyFor returns the key a token of this IdP with the given key ID is
// checked against: the listed key with that ID, or the token key. A token
// naming an unknown key is checked against the token key and fails there.
func (iss *Issuer) tokenKeyFor(kid string) *ecdsa.PublicKey {
	if kid != "" {
		for _, k := range iss.otherTokenKeys {
			if keyIDOf(k) == kid {
				return k
			}
		}
	}
	return &iss.privateKey.PublicKey
}
