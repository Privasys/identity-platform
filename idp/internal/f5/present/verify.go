// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package present

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Privasys/idp/internal/f5/jose"
	"github.com/Privasys/idp/internal/f5/sdjwt"
)

// KBWindow bounds |now - iat| of a KB-JWT: it is signed in the sign-in's
// own Face ID, just before it is sent.
const KBWindow = 2 * time.Minute

// MaxPresentation bounds a presentation's size (about 12 KB with an
// ML-DSA-65 holder key).
const MaxPresentation = 64 << 10

// Expect is what a presentation must match: this sign-in.
type Expect struct {
	// Aud is the client id the sign-in is for.
	Aud string
	// Nonce is privasys.id's own nonce for this sign-in.
	Nonce string
	// Requested names the attributes the app asked for. A presentation
	// discloses only from these (the consent screen's rule: what was asked,
	// nothing more).
	Requested []string
	Now       time.Time
}

// Presentation is a presentation that passed every check.
type Presentation struct {
	// Thumbprint is the holder key's RFC 7638 thumbprint.
	Thumbprint string
	HolderJWK  jose.JWK
	Disclosed  []string
	// Values are the disclosed claims' values, as the credential carries them.
	Values map[string]any
	Exp    time.Time
}

// Verify checks a presentation: both issuer signatures under the pinned
// pair, the disclosures against the _sd digests, iss, vct and exp, the
// disclosed names against the request, the KB-JWT (typ kb+jwt, signed by
// cnf.jwk with the algorithm its type fixes, aud, nonce, iat, sd_hash).
// Whether the holder key is live and belongs to this account is the caller's
// check (the registry): that is the revocation check.
func (c *Config) Verify(raw []byte, want Expect) (*Presentation, error) {
	if c == nil {
		return nil, errors.New("f5: presentations are not accepted here yet")
	}
	if len(raw) == 0 || len(raw) > MaxPresentation {
		return nil, errors.New("f5: the presentation is empty or too large")
	}
	if want.Aud == "" || want.Nonce == "" || want.Now.IsZero() {
		return nil, errors.New("f5: incomplete expectation")
	}
	cred, err := sdjwt.Verify(raw, c.policy(), sdjwt.Expect{
		Iss: c.Issuer, Vct: VCT, Now: want.Now, Skew: time.Minute,
	})
	if err != nil {
		return nil, err
	}
	if len(cred.Disclosed) == 0 {
		return nil, errors.New("f5: the presentation discloses nothing")
	}
	for _, name := range cred.Disclosed {
		if !slices.Contains(want.Requested, name) {
			return nil, fmt.Errorf("f5: %q was not asked for", name)
		}
	}
	if err := sdjwt.VerifyKB(cred, sdjwt.KBCheck{Aud: want.Aud, Nonce: want.Nonce, Now: want.Now, Window: KBWindow}); err != nil {
		return nil, err
	}
	jwk, err := sdjwt.HolderKey(cred)
	if err != nil {
		return nil, err
	}
	tp, err := jwk.Thumbprint()
	if err != nil {
		return nil, err
	}
	exp, _ := cred.Claims["exp"].(interface{ Int64() (int64, error) })
	var expAt time.Time
	if exp != nil {
		if n, err := exp.Int64(); err == nil {
			expAt = time.Unix(n, 0)
		}
	}
	values := make(map[string]any, len(cred.Disclosed))
	for _, name := range cred.Disclosed {
		values[name] = cred.Claims[name]
	}
	return &Presentation{
		Thumbprint: tp, HolderJWK: jwk,
		Disclosed: cred.Disclosed, Values: values, Exp: expAt,
	}, nil
}
