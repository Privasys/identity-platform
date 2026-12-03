// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package framekey checks that a request comes from the sign-in frame of one
// browser. The frame holds a key no script can read, and proves it with a
// DPoP proof (RFC 9449) on the requests that need it.
//
// The time of a proof is judged by a nonce this server issued, never by the
// browser's clock: a browser whose clock is wrong must not be signed out.
package framekey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// Header carries the proof, and NonceHeader the nonce for the next one.
	Header      = "DPoP"
	NonceHeader = "DPoP-Nonce"
	proofTyp    = "dpop+jwt"
	nonceTTL    = 5 * time.Minute
	maxProof    = 4096
	maxJTI      = 128
	// maxSeen bounds the remembered proofs. A full table refuses new ones
	// rather than forget one that could then be used again.
	maxSeen = 200_000
)

var (
	// ErrNoProof means the request carries no proof.
	ErrNoProof = errors.New("no proof of the frame's key")
	// ErrNonce means the proof has no current nonce. The caller sends one
	// (SetNonce) and the frame tries again, once.
	ErrNonce = errors.New("use_dpop_nonce")
	// ErrProof means the proof is refused, whatever the nonce.
	ErrProof = errors.New("the proof of the frame's key is not valid")
)

// Verifier checks proofs for one issuer.
type Verifier struct {
	issuerURL string
	secret    []byte
	now       func() time.Time

	mu    sync.Mutex
	seen  map[string]time.Time // thumbprint and jti, until when it is refused
	swept time.Time
}

// New makes a verifier. secret keys the nonces; every instance of the server
// must use the same one.
func New(issuerURL string, secret []byte) *Verifier {
	return &Verifier{
		issuerURL: strings.TrimRight(issuerURL, "/"), secret: secret,
		now: time.Now, seen: make(map[string]time.Time),
	}
}

// Expect is what a proof must be bound to, beside the request itself. An
// empty field must be absent from the proof.
type Expect struct {
	AccessToken string // hashed into the claim ath
	SDKPub      []byte // hashed into the claim spk
}

// FromFrame is SameOrigin for this issuer.
func (v *Verifier) FromFrame(r *http.Request) bool { return SameOrigin(r, v.issuerURL) }

// SameOrigin reports whether the request was made by a page of the issuer's
// own origin, as far as the browser says: no page can set either header.
func SameOrigin(r *http.Request, issuerURL string) bool {
	if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, strings.TrimRight(issuerURL, "/")) {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin"
}

// SetNonce gives the response a fresh nonce.
func (v *Verifier) SetNonce(w http.ResponseWriter) {
	w.Header().Set(NonceHeader, v.nonce(v.now()))
}

// nonce is the server's time under a MAC, so nothing is stored for it.
func (v *Verifier) nonce(t time.Time) string {
	b := binary.BigEndian.AppendUint64(nil, uint64(t.Unix()))
	m := hmac.New(sha256.New, v.secret)
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(m.Sum(b))
}

func (v *Verifier) nonceCurrent(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 8+sha256.Size {
		return false
	}
	t := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	if !hmac.Equal([]byte(s), []byte(v.nonce(t))) {
		return false
	}
	age := v.now().Sub(t)
	return age >= -time.Second && age < nonceTTL
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d"`
}

type claims struct {
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	JTI   string `json:"jti"`
	Nonce string `json:"nonce"`
	ATH   string `json:"ath"`
	SPK   string `json:"spk"`
}

// Verify checks the request's proof and returns the thumbprint (RFC 7638) of
// the key that made it. A proof is accepted once.
func (v *Verifier) Verify(r *http.Request, want Expect) (string, error) {
	proofs := r.Header.Values(Header)
	if len(proofs) == 0 {
		return "", ErrNoProof
	}
	if len(proofs) != 1 || len(proofs[0]) > maxProof {
		return "", ErrProof
	}
	parts := strings.Split(proofs[0], ".")
	if len(parts) != 3 {
		return "", ErrProof
	}
	var hdr struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		JWK jwk    `json:"jwk"`
	}
	var c claims
	if decode(parts[0], &hdr) != nil || decode(parts[1], &c) != nil {
		return "", ErrProof
	}
	if hdr.Typ != proofTyp || hdr.Alg != "ES256" || hdr.JWK.D != "" {
		return "", ErrProof
	}
	pub, jkt, err := hdr.JWK.key()
	if err != nil {
		return "", ErrProof
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return "", ErrProof
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "", ErrProof
	}
	if c.HTM != r.Method || !v.isThisURL(c.HTU, r.URL) || c.JTI == "" || len(c.JTI) > maxJTI {
		return "", ErrProof
	}
	if c.ATH != hashOf([]byte(want.AccessToken)) || c.SPK != hashOf(want.SDKPub) {
		return "", ErrProof
	}
	// Last, so that a nonce is asked for only where a new one would help.
	if !v.nonceCurrent(c.Nonce) {
		return "", ErrNonce
	}
	if !v.first(jkt + "." + c.JTI) {
		return "", ErrProof
	}
	return jkt, nil
}

// isThisURL compares the proof's htu with the request, by this issuer's
// origin and the path; a query is not part of it.
func (v *Verifier) isThisURL(htu string, u *url.URL) bool {
	p, err := url.Parse(htu)
	if err != nil || p.RawQuery != "" || p.Fragment != "" {
		return false
	}
	return p.Scheme+"://"+p.Host == v.issuerURL && p.EscapedPath() == u.EscapedPath()
}

// first reports whether key was not seen while its nonce could be current.
func (v *Verifier) first(key string) bool {
	now := v.now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if now.Sub(v.swept) > time.Minute {
		v.swept = now
		for k, until := range v.seen {
			if now.After(until) {
				delete(v.seen, k)
			}
		}
	}
	if until, ok := v.seen[key]; ok && !now.After(until) {
		return false
	}
	if len(v.seen) >= maxSeen {
		return false
	}
	v.seen[key] = now.Add(nonceTTL + time.Minute)
	return true
}

func decode(part string, into any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// hashOf is the base64url SHA-256 of b, and "" for nothing.
func hashOf(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (k jwk) key() (*ecdsa.PublicKey, string, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, "", ErrProof
	}
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, "", ErrProof
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil, "", err
	}
	// The members of RFC 7638, in its order. Both values are 32 bytes in
	// canonical base64url, so one key has one thumbprint.
	canon := `{"crv":"P-256","kty":"EC","x":"` + base64.RawURLEncoding.EncodeToString(x) +
		`","y":"` + base64.RawURLEncoding.EncodeToString(y) + `"}`
	return pub, hashOf([]byte(canon)), nil
}
