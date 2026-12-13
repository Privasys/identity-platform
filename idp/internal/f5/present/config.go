// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package present checks F5 presentations (design f5-verifier-proofs,
// section 4): an SD-JWT VC the Attribute Verifier issued, dual-signed
// (ES256 and ML-DSA-65, RFC 9901 general serialization), with the
// disclosures the holder chose and a KB-JWT signed by the per-app holder key.
//
// privasys.id checks both issuer signatures against the pair it pinned from
// the verifier's attested certificate (OID 5.4.3, SHA-256 of the ES256 SPKI
// DER; OID 5.4.4, SHA-256 of the raw ML-DSA-65 key), never against what a
// token names. With no pins configured the path is dormant: every
// presentation is refused.
package present

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/Privasys/idp/internal/f5/jose"
)

// VCT is the credential type the verifier issues.
const VCT = "https://vct.privasys.org/verified-attributes/v1"

// TypCredential is the credential's JOSE typ.
const TypCredential = "dc+sd-jwt"

// Config is the pinned verifier.
type Config struct {
	// Issuer is the verifier's issuer origin; a credential's iss must equal
	// it exactly, and status lists are fetched only under Issuer+"/status/".
	Issuer string
	// ES256 and MLDSA are the pinned pair.
	ES256 jose.PinnedKey
	MLDSA jose.PinnedKey
}

// Pins are the hashes read from the verifier's attested certificate.
type Pins struct {
	ES256SPKI []byte // OID 5.4.3
	MLDSARaw  []byte // OID 5.4.4
}

// ParsePins reads "es256=<hex>,mldsa65=<hex>".
func ParsePins(s string) (Pins, error) {
	var p Pins
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return Pins{}, errors.New("f5 pins: want es256=<hex>,mldsa65=<hex>")
		}
		b, err := hex.DecodeString(strings.TrimSpace(val))
		if err != nil || len(b) != sha256.Size {
			return Pins{}, fmt.Errorf("f5 pins: %s is not a SHA-256 in hex", name)
		}
		switch strings.TrimSpace(name) {
		case "es256":
			if p.ES256SPKI != nil {
				return Pins{}, errors.New("f5 pins: es256 twice")
			}
			p.ES256SPKI = b
		case "mldsa65":
			if p.MLDSARaw != nil {
				return Pins{}, errors.New("f5 pins: mldsa65 twice")
			}
			p.MLDSARaw = b
		default:
			return Pins{}, fmt.Errorf("f5 pins: unknown pin %q", name)
		}
	}
	if p.ES256SPKI == nil || p.MLDSARaw == nil {
		return Pins{}, errors.New("f5 pins: both es256 and mldsa65 are required")
	}
	return p, nil
}

// Load builds the configuration from the three settings. All three empty
// gives (nil, nil): the path is dormant. Any one set without the others,
// or a key that does not match its pin, is an error.
func Load(issuer, jwksRaw, pinsRaw string) (*Config, error) {
	issuer, jwksRaw, pinsRaw = strings.TrimSpace(issuer), strings.TrimSpace(jwksRaw), strings.TrimSpace(pinsRaw)
	if issuer == "" && jwksRaw == "" && pinsRaw == "" {
		return nil, nil
	}
	if issuer == "" || jwksRaw == "" || pinsRaw == "" {
		return nil, errors.New("f5: the verifier issuer, JWKS and pins go together")
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("f5: the verifier issuer must be an https origin")
	}
	pins, err := ParsePins(pinsRaw)
	if err != nil {
		return nil, err
	}
	if err := jose.StrictJSON([]byte(jwksRaw)); err != nil {
		return nil, fmt.Errorf("f5 jwks: %w", err)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwksRaw), &set); err != nil {
		return nil, errors.New("f5 jwks: not a JWK set")
	}
	c := &Config{Issuer: issuer}
	for _, raw := range set.Keys {
		var k jose.JWK
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, errors.New("f5 jwks: a key does not parse")
		}
		if k.Status == "retired" {
			// Kept by the verifier for old artefacts; never for a
			// presentation.
			continue
		}
		if k.Kid == "" {
			return nil, errors.New("f5 jwks: a key without kid")
		}
		pub, err := k.Public()
		if err != nil {
			return nil, fmt.Errorf("f5 jwks: %w", err)
		}
		switch p := pub.(type) {
		case *ecdsa.PublicKey:
			if c.ES256.Key != nil {
				return nil, errors.New("f5 jwks: two current ES256 keys")
			}
			der, err := x509.MarshalPKIXPublicKey(p)
			if err != nil {
				return nil, err
			}
			h := sha256.Sum256(der)
			if !bytes.Equal(h[:], pins.ES256SPKI) {
				return nil, errors.New("f5 jwks: the ES256 key does not match pin 5.4.3")
			}
			c.ES256 = jose.PinnedKey{Kid: k.Kid, Alg: jose.AlgES256, Key: p}
		case *mldsa.PublicKey:
			if c.MLDSA.Key != nil {
				return nil, errors.New("f5 jwks: two current ML-DSA-65 keys")
			}
			h := sha256.Sum256(p.Bytes())
			if !bytes.Equal(h[:], pins.MLDSARaw) {
				return nil, errors.New("f5 jwks: the ML-DSA-65 key does not match pin 5.4.4")
			}
			c.MLDSA = jose.PinnedKey{Kid: k.Kid, Alg: jose.AlgMLDSA65, Key: p}
		default:
			return nil, errors.New("f5 jwks: a key of another type")
		}
	}
	if c.ES256.Key == nil || c.MLDSA.Key == nil {
		return nil, errors.New("f5 jwks: the pair needs one ES256 and one ML-DSA-65 key")
	}
	if c.ES256.Kid == c.MLDSA.Kid {
		return nil, errors.New("f5 jwks: the two keys share a kid")
	}
	return c, nil
}

func (c *Config) policy() jose.GeneralPolicy {
	return jose.GeneralPolicy{
		Typ:    TypCredential,
		Pair:   []jose.PinnedKey{c.ES256, c.MLDSA},
		Verify: []string{c.ES256.Kid, c.MLDSA.Kid},
	}
}

// statusPrefix is where this verifier's status lists live.
func (c *Config) statusPrefix() string { return c.Issuer + "/status/" }

// StatusURIAllowed reports whether uri is one of this verifier's production
// status lists: <issuer>/status/<instance>/<n>, never under dev/.
func (c *Config) StatusURIAllowed(uri string) bool {
	rest, ok := strings.CutPrefix(uri, c.statusPrefix())
	if !ok || rest == "" || strings.HasPrefix(rest, "dev/") {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.Contains(rest, "..") {
		return false
	}
	return true
}
