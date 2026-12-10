// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package pushseal seals push payloads to a wallet phone's X-Wing push key
// (wallet E2, HPKE profile: X-Wing, HKDF-SHA256, AES-256-GCM, base mode,
// single shot).
//
// Each phone registers one static X-Wing key per identity; privasys.id holds
// only these public keys. A sealed payload is base64url(enc || ct), enc 1120
// bytes. The info names the use; the associated data binds the notification
// type, the identity, the phone and the message, so a sealed payload cannot
// be re-addressed to another identity or phone, or delivered as another
// message. The phone's key opens nothing but this info (the wallet's native
// library enforces it).
package pushseal

import (
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"strings"
)

// Info is the HPKE info of every push payload: the use and its version.
const Info = "privasys-notify/v2"

// PublicKeyLen is an X-Wing public key's size in bytes.
const PublicKeyLen = 1216

// EncLen is an X-Wing encapsulation's size in bytes.
const EncLen = 1120

var errKey = errors.New("an X-Wing push key is 1216 bytes, base64url")

func decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// parse returns the key, or an error unless it is exactly an X-Wing public
// key that Go's hpke accepts.
func parse(pubB64 string) (hpke.PublicKey, error) {
	raw, err := decode(pubB64)
	if err != nil || len(raw) != PublicKeyLen {
		return nil, errKey
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(raw)
	if err != nil {
		return nil, errKey
	}
	return pk, nil
}

// ValidPublicKey reports whether pubB64 is an X-Wing public key.
func ValidPublicKey(pubB64 string) bool {
	_, err := parse(pubB64)
	return err == nil
}

// AAD is the associated data of a push payload:
// type || 0 || user id || 0 || device tag || 0 || message id.
func AAD(typ, userID, deviceTag, messageID string) []byte {
	return []byte(typ + "\x00" + userID + "\x00" + deviceTag + "\x00" + messageID)
}

// Seal seals payload to the phone's X-Wing key: base64url(enc || ct).
func Seal(pubB64, typ, userID, deviceTag, messageID string, payload []byte) (string, error) {
	pk, err := parse(pubB64)
	if err != nil {
		return "", err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(Info))
	if err != nil {
		return "", err
	}
	ct, err := s.Seal(AAD(typ, userID, deviceTag, messageID), payload)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(append(enc, ct...)), nil
}
