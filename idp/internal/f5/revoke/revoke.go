// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package revoke asks the Attribute Verifier to revoke status indices
// (F5 section 7): privasys.id sends indices only, never an app, account or
// device, in a compact JWS signed by a key used for nothing else
// (typ privasys-revoke+jwt), published at /revocation/jwks and pinned by the
// verifier apart from the wallet-provider keys.
package revoke

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Privasys/idp/internal/f5/holders"
	"github.com/Privasys/idp/internal/f5/jose"
)

// Typ is the request's JOSE typ.
const Typ = "privasys-revoke+jwt"

// Iss is who asks.
const Iss = "https://privasys.id"

// Label names the derived key's purpose (DeriveSecret).
const Label = "f5-revocation-key-v1"

// MaxBatch is the most indices one request carries (the verifier's limit).
const MaxBatch = 64

// validity is exp - iat (the verifier allows at most 300 s).
const validity = 5 * time.Minute

// Key is the revocation signing key.
type Key struct {
	priv *ecdsa.PrivateKey
	kid  string
}

// NewKey derives the key from derive(label): the same key across restarts
// and token-key changes. A 32-byte value outside the P-256 scalar range
// (odds about 2^-32) moves to the next label.
func NewKey(derive func(purpose string) []byte) (*Key, error) {
	for i := 0; i < 8; i++ {
		label := Label
		if i > 0 {
			label += "/" + strconv.Itoa(i)
		}
		priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), derive(label))
		if err != nil {
			continue
		}
		tp, err := jose.ECJWK(&priv.PublicKey).Thumbprint()
		if err != nil {
			return nil, err
		}
		return &Key{priv: priv, kid: tp}, nil
	}
	return nil, errors.New("revoke: no usable key")
}

// Kid is the key's id (its RFC 7638 thumbprint).
func (k *Key) Kid() string { return k.kid }

// Alg is ES256.
func (k *Key) Alg() string { return jose.AlgES256 }

// SignRaw signs a JWS signing input.
func (k *Key) SignRaw(in []byte) ([]byte, error) { return jose.SignES256Raw(k.priv, in) }

// HandleJWKS serves the key at /revocation/jwks.
func (k *Key) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	j := jose.ECJWK(&k.priv.PublicKey)
	j.Kid, j.Alg, j.Use = k.kid, jose.AlgES256, "sig"
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(map[string]any{"keys": []jose.JWK{j}})
}

// Entry is one index to revoke.
type Entry struct {
	URI string `json:"uri"`
	Idx int64  `json:"idx"`
}

// Request signs a revocation request for aud (the verifier's issuer origin).
func (k *Key) Request(aud string, entries []Entry, now time.Time) (string, error) {
	if len(entries) == 0 || len(entries) > MaxBatch {
		return "", errors.New("revoke: 1 to 64 entries")
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	return jose.SignCompact(k, Typ, map[string]any{
		"iss": Iss, "aud": aud,
		"iat": now.Unix(), "exp": now.Add(validity).Unix(),
		"jti": jose.B64(jti), "revoke": entries,
	})
}

// Sender drains the queue to the verifier.
type Sender struct {
	Key      *Key
	Store    *holders.Store
	Verifier string // the verifier's issuer origin
	Client   *http.Client
	Now      func() time.Time
}

// outcome of one request.
type outcome int

const (
	sent outcome = iota
	refused
	retryLater
)

// Run drains the queue every interval until ctx ends. The verifier caps
// revocations at 120 a minute, so a full batch every 40 s stays under it.
func (s *Sender) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if wait := s.Once(ctx); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once sends one batch. It returns how long to wait before the next one
// when the verifier asked for a pause.
func (s *Sender) Once(ctx context.Context) time.Duration {
	rs, err := s.Store.Pending(MaxBatch)
	if err != nil {
		log.Printf("f5 revoke: queue: %v", err)
		return 0
	}
	if len(rs) == 0 {
		return 0
	}
	out, wait, why := s.send(ctx, rs)
	switch out {
	case sent:
		ids := idsOf(rs)
		if err := s.Store.Sent(ids); err != nil {
			log.Printf("f5 revoke: mark sent: %v", err)
		}
	case refused:
		// All or nothing: find the bad entry by sending one at a time.
		if len(rs) == 1 {
			log.Printf("f5 revoke: the verifier refused an index: %s", why)
			s.Store.Abandon(idsOf(rs), why)
			return 0
		}
		for _, r := range rs {
			if w := s.single(ctx, r); w > 0 {
				return w
			}
		}
	case retryLater:
		s.Store.Failed(idsOf(rs), why)
	}
	return wait
}

func (s *Sender) single(ctx context.Context, r holders.Revocation) time.Duration {
	out, wait, why := s.send(ctx, []holders.Revocation{r})
	switch out {
	case sent:
		s.Store.Sent([]int64{r.ID})
	case refused:
		log.Printf("f5 revoke: the verifier refused an index: %s", why)
		s.Store.Abandon([]int64{r.ID}, why)
	default:
		s.Store.Failed([]int64{r.ID}, why)
	}
	return wait
}

func (s *Sender) send(ctx context.Context, rs []holders.Revocation) (outcome, time.Duration, string) {
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	entries := make([]Entry, len(rs))
	for i, r := range rs {
		entries[i] = Entry{URI: r.StatusURI, Idx: r.StatusIdx}
	}
	tok, err := s.Key.Request(s.Verifier, entries, now)
	if err != nil {
		return retryLater, 0, err.Error()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Verifier+"/status/revoke", bytes.NewReader([]byte(tok)))
	if err != nil {
		return retryLater, 0, err.Error()
	}
	req.Header.Set("Content-Type", "application/jwt")
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return retryLater, 0, "network: " + err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode == http.StatusOK:
		return sent, 0, ""
	case resp.StatusCode == http.StatusBadRequest:
		return refused, 0, fmt.Sprintf("400 %s", bytes.TrimSpace(body))
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := time.Minute
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 && n < 3600 {
			wait = time.Duration(n) * time.Second
		}
		return retryLater, wait, "429"
	default:
		// 503 before the cut-off or while the state is not anchored, 5xx:
		// not recorded. The next try is a new request (new jti, iat, exp).
		return retryLater, 0, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
}

func idsOf(rs []holders.Revocation) []int64 {
	ids := make([]int64, len(rs))
	for i, r := range rs {
		ids[i] = r.ID
	}
	return ids
}
