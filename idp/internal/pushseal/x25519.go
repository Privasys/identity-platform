// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package pushseal

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// X25519Info domain-separates the HKDF derivation of SealX25519.
const X25519Info = "privasys-notify-v1"

// ErrX25519Key is a sealing key that is not 32 raw bytes, base64url.
var ErrX25519Key = errors.New("wallet sealing key must be base64url of 32 raw bytes")

// SealX25519 encrypts payload to an identity's X25519 sealing key, for a
// phone with no X-Wing push key (an older wallet):
//
//	key = HKDF-SHA256(X25519(eph, wallet_pub), info=X25519Info),
//	out = base64url(eph_pub || nonce || XChaCha20-Poly1305(key, nonce, payload, aad=typ)).
func SealX25519(encPubB64, typ string, payload []byte) (string, error) {
	pubRaw, err := base64.RawURLEncoding.DecodeString(encPubB64)
	if err != nil || len(pubRaw) != 32 {
		return "", ErrX25519Key
	}
	curve := ecdh.X25519()
	walletPub, err := curve.NewPublicKey(pubRaw)
	if err != nil {
		return "", err
	}
	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := ephPriv.ECDH(walletPub)
	if err != nil {
		return "", err
	}
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte(X25519Info)), key); err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nil, nonce, payload, []byte(typ))
	out := make([]byte, 0, 32+len(nonce)+len(ct))
	out = append(out, ephPriv.PublicKey().Bytes()...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.RawURLEncoding.EncodeToString(out), nil
}
