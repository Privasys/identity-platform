// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package serviceaccount checks the keys of machine users and what they sign
// to get a token (RFC 7523). The private keys are made where they are used and
// never come here.
package serviceaccount

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Key is a public key as it is stored.
type Key struct {
	ID  string // of the key itself: the start of the SHA-256 of its DER
	PEM string
	DER []byte
	pub crypto.PublicKey
}

// ParseKey reads a public key (PEM, SubjectPublicKeyInfo): RSA of 2048 to 4096
// bits, or P-256.
func ParseKey(in string) (*Key, error) {
	block, _ := pem.Decode([]byte(in))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("a public key in PEM is required")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the public key cannot be read")
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 || n > 4096 {
			return nil, fmt.Errorf("an RSA key has 2048 to 4096 bits, not %d", n)
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("an EC key is on P-256")
		}
	default:
		return nil, errors.New("the key must be RSA or P-256")
	}
	// Written again, so that one key has one form.
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return &Key{
		ID: hex.EncodeToString(sum[:8]), DER: der, pub: pub,
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, nil
}

// Asserted is who an assertion says it is from, before anything is checked.
type Asserted struct{ AccountID, KeyID string }

// Read returns what an assertion says about itself.
func Read(assertion string) (Asserted, error) {
	var claims jwt.RegisteredClaims
	tok, _, err := jwt.NewParser().ParseUnverified(assertion, &claims)
	if err != nil {
		return Asserted{}, errors.New("malformed assertion")
	}
	kid, _ := tok.Header["kid"].(string)
	if claims.Subject == "" || kid == "" {
		return Asserted{}, errors.New("the assertion needs sub and kid")
	}
	return Asserted{AccountID: claims.Subject, KeyID: kid}, nil
}

// maxLife is how far ahead an assertion may end.
const maxLife = 2 * time.Hour

// Verify checks an assertion against the account's key: signature, audience
// (this server), and an end within maxLife.
func Verify(assertion, publicKey, audience string) error {
	key, err := ParseKey(publicKey)
	if err != nil {
		return err
	}
	method := "RS256"
	if _, ok := key.pub.(*ecdsa.PublicKey); ok {
		method = "ES256"
	}
	var claims jwt.RegisteredClaims
	_, err = jwt.ParseWithClaims(assertion, &claims, func(*jwt.Token) (any, error) { return key.pub, nil },
		jwt.WithValidMethods([]string{method}), jwt.WithAudience(audience), jwt.WithExpirationRequired())
	if err == nil && time.Until(claims.ExpiresAt.Time) > maxLife {
		err = errors.New("the assertion lives too long")
	}
	return err
}
