// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessions

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"

	"github.com/Privasys/idp/internal/tokens"
	"github.com/fxamacker/cbor/v2"
)

// Voucher version 2 (sealed-sessions-wire-v3.md §4): the voucher of a
// session on wire v3. Its keys carry their algorithm, its signatures are
// lists, and it states the lowest wire version the enclave accepts.

// The labels of the two signatures over a voucher v2, registered in the
// signature profile. Each signs label || 0x00 || what it covers.
const (
	VoucherV2HolderLabel = "privasys-voucher-sig-v2"
	VoucherV2IdPLabel    = "privasys-voucher-idp-sig-v2"
)

// The algorithms a voucher v2 names.
const (
	AlgES256P256 = "ES256-P256"
	AlgMLDSA65   = "ML-DSA-65"
)

const (
	mldsa65PublicKeyLen = 1952
	// XWingPublicKeyLen is the size of the frame's wire v3 key.
	XWingPublicKeyLen = 1216
	// voucherV2WireMin is the one wire version a voucher v2 may state.
	voucherV2WireMin = 3
	maxVoucherKeys   = 4
)

// VoucherKey is one key of a voucher v2: [alg, pub].
type VoucherKey struct {
	_   struct{} `cbor:",toarray"`
	Alg string
	Pub []byte
}

// VoucherV2 is the payload of a voucher v2. Keys 6 and 10 of version 1 are
// not used: the enclave's and the holder's keys are lists with their
// algorithm (12, 13).
type VoucherV2 struct {
	V              uint64       `cbor:"1,keyasint"`
	Sub            string       `cbor:"2,keyasint"`
	SID            string       `cbor:"3,keyasint"`
	WorkloadDigest []byte       `cbor:"4,keyasint"`
	EncMeas        []byte       `cbor:"5,keyasint"`
	QuoteHash      []byte       `cbor:"7,keyasint"`
	NotBefore      uint64       `cbor:"8,keyasint"`
	NotAfter       uint64       `cbor:"9,keyasint"`
	WireMin        uint64       `cbor:"11,keyasint"`
	EnclaveKeys    []VoucherKey `cbor:"12,keyasint"`
	HolderKeys     []VoucherKey `cbor:"13,keyasint"`
}

// VoucherSig is one signature of a voucher v2 envelope.
type VoucherSig struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Sig string `json:"sig"` // base64url, raw
}

// EnvelopeV2 is the JSON transport of a voucher v2.
type EnvelopeV2 struct {
	V          uint8        `json:"v"`
	Payload    string       `json:"payload"` // base64url(canonical CBOR)
	HolderSigs []VoucherSig `json:"holder_sigs"`
	IdPSigs    []VoucherSig `json:"idp_sigs"`
	// Bind is made for one use and never stored.
	Bind string `json:"bind,omitempty"`
}

var voucherV2Dec = func() cbor.DecMode {
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// DecodeVoucherV2 parses a voucher v2 payload and refuses anything but its one
// canonical encoding: unknown or repeated keys, indefinite lengths, tags, and
// any encoding that does not come back byte for byte.
func DecodeVoucherV2(b []byte) (*VoucherV2, error) {
	var p VoucherV2
	if err := voucherV2Dec.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("decode voucher v2: %w", err)
	}
	again, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		return nil, err
	}
	canonical, err := again.Marshal(&p)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, b) {
		return nil, errors.New("voucher v2 is not in canonical form")
	}
	return &p, nil
}

// VoucherKeyID is a key's identifier in a voucher: the first 8 bytes of the
// SHA-256 of its raw public key, base64url (signature profile §3).
func VoucherKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

// checkVoucherKeys checks one list of keys: known algorithms of the right
// size, sorted by algorithm, none twice, one to four.
func checkVoucherKeys(what string, keys []VoucherKey) error {
	if len(keys) == 0 || len(keys) > maxVoucherKeys {
		return fmt.Errorf("%s: one to %d keys", what, maxVoucherKeys)
	}
	for i, k := range keys {
		if i > 0 && keys[i-1].Alg >= k.Alg {
			return fmt.Errorf("%s: keys must be sorted by algorithm, each once", what)
		}
		switch k.Alg {
		case AlgES256P256:
			if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k.Pub); err != nil {
				return fmt.Errorf("%s: %s key: %v", what, k.Alg, err)
			}
		case AlgMLDSA65:
			if len(k.Pub) != mldsa65PublicKeyLen {
				return fmt.Errorf("%s: %s key must be %d bytes", what, k.Alg, mldsa65PublicKeyLen)
			}
		default:
			return fmt.Errorf("%s: unknown algorithm %.40q", what, k.Alg)
		}
	}
	return nil
}

func keyOf(keys []VoucherKey, alg string) []byte {
	if i := slices.IndexFunc(keys, func(k VoucherKey) bool { return k.Alg == alg }); i >= 0 {
		return keys[i].Pub
	}
	return nil
}

// checkVoucherV2 checks what a voucher v2 states, before any signature.
func checkVoucherV2(p *VoucherV2) error {
	if p.V != 2 {
		return fmt.Errorf("not a voucher v2 (v=%d)", p.V)
	}
	if len(p.WorkloadDigest) != 32 || len(p.EncMeas) != 32 || len(p.QuoteHash) != 32 {
		return errors.New("hash fields must be 32 bytes")
	}
	if p.WireMin != voucherV2WireMin {
		return fmt.Errorf("wire_min must be %d", voucherV2WireMin)
	}
	if err := checkVoucherKeys("enclave_keys", p.EnclaveKeys); err != nil {
		return err
	}
	// The enclave of wire v3 signs with both keys, and both are required.
	if keyOf(p.EnclaveKeys, AlgES256P256) == nil || keyOf(p.EnclaveKeys, AlgMLDSA65) == nil {
		return errors.New("enclave_keys must hold an ES256-P256 and an ML-DSA-65 key")
	}
	if err := checkVoucherKeys("holder_keys", p.HolderKeys); err != nil {
		return err
	}
	if keyOf(p.HolderKeys, AlgES256P256) == nil {
		return errors.New("holder_keys must hold the passkey (ES256-P256)")
	}
	// privasys.id checks every holder signature or accepts none. It cannot
	// check ML-DSA yet, so a holder ML-DSA key is refused, never let through.
	if keyOf(p.HolderKeys, AlgMLDSA65) != nil {
		return errors.New("an ML-DSA-65 holder key cannot be checked here yet")
	}
	return nil
}

// labelled is label || 0x00 || parts.
func labelled(label string, parts ...[]byte) []byte {
	out := append([]byte(label), 0)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// holdersDigest is the SHA-256 over each holder signature, in order, as
// u16(len(alg)) || alg || u16(len(sig)) || sig: what privasys.id countersigns
// beside the payload, so no holder signature can be swapped under it.
func holdersDigest(algs []string, sigs [][]byte) []byte {
	h := sha256.New()
	for i := range algs {
		_ = binary.Write(h, binary.BigEndian, uint16(len(algs[i])))
		h.Write([]byte(algs[i]))
		_ = binary.Write(h, binary.BigEndian, uint16(len(sigs[i])))
		h.Write(sigs[i])
	}
	return h.Sum(nil)
}

// PutEncAuthV2 checks a voucher v2 and its holder signatures, countersigns it
// and stores it beside the session's version 1 vouchers. The holder checks are
// those of version 1 (checkVoucherHolder).
func (s *Store) PutEncAuthV2(userID, appID string, payload []byte, holderSigs []VoucherSig, host string, issuer *tokens.Issuer) (*EnvelopeV2, error) {
	p, err := DecodeVoucherV2(payload)
	if err != nil {
		return nil, err
	}
	if err := checkVoucherV2(p); err != nil {
		return nil, err
	}
	passkey := keyOf(p.HolderKeys, AlgES256P256)
	if err := s.checkVoucherHolder(userID, appID, p.SID, p.Sub, p.NotBefore, p.NotAfter, passkey, issuer); err != nil {
		return nil, err
	}

	// One signature per holder key, in the keys' order, each by its key.
	if len(holderSigs) != len(p.HolderKeys) {
		return nil, errors.New("holder_sigs must hold one signature per holder key")
	}
	message := labelled(VoucherV2HolderLabel, payload)
	algs := make([]string, len(holderSigs))
	raws := make([][]byte, len(holderSigs))
	for i, hs := range holderSigs {
		k := p.HolderKeys[i]
		if hs.Alg != k.Alg || hs.Kid != VoucherKeyID(k.Pub) {
			return nil, fmt.Errorf("holder_sigs[%d] does not name holder key %d", i, i)
		}
		raw, err := base64.RawURLEncoding.DecodeString(hs.Sig)
		if err != nil {
			return nil, fmt.Errorf("holder_sigs[%d]: invalid base64url", i)
		}
		switch k.Alg {
		case AlgES256P256:
			if err := VerifyES256Raw(k.Pub, raw, message); err != nil {
				return nil, fmt.Errorf("holder_sigs[%d]: %w", i, err)
			}
		default:
			return nil, fmt.Errorf("holder_sigs[%d]: %s cannot be checked here", i, k.Alg)
		}
		algs[i], raws[i] = hs.Alg, raw
	}

	idpSig, kid, err := issuer.SignVoucherV2(labelled(VoucherV2IdPLabel, payload, holdersDigest(algs, raws)))
	if err != nil {
		return nil, fmt.Errorf("idp_sig: %w", err)
	}
	env := &EnvelopeV2{
		V:          2,
		Payload:    base64.RawURLEncoding.EncodeToString(payload),
		HolderSigs: holderSigs,
		IdPSigs:    []VoucherSig{{Alg: AlgES256P256, Kid: kid, Sig: base64.RawURLEncoding.EncodeToString(idpSig)}},
	}
	blob, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(
		`INSERT INTO session_encauth_v2 (sid, workload_digest, host, blob) VALUES (?, ?, ?, ?)
		 ON CONFLICT(sid, workload_digest) DO UPDATE SET host = excluded.host, blob = excluded.blob, created_at = CURRENT_TIMESTAMP`,
		p.SID, p.WorkloadDigest, host, blob,
	); err != nil {
		return nil, fmt.Errorf("store encauth v2: %w", err)
	}
	return env, nil
}

// GetEncAuthV2 returns the session's voucher v2 for host, or ErrNotFound. A
// revoked session has none.
func (s *Store) GetEncAuthV2(sid, host string) (*EnvelopeV2, error) {
	var blob []byte
	err := s.db.QueryRow(
		`SELECT se.blob FROM session_encauth_v2 se
		   JOIN sessions s ON s.sid = se.sid
		  WHERE se.sid = ? AND se.host = ? AND s.revoked_at IS NULL
		  ORDER BY se.created_at DESC LIMIT 1`,
		sid, host).Scan(&blob)
	if err != nil || len(blob) == 0 {
		return nil, ErrNotFound
	}
	var env EnvelopeV2
	if err := json.Unmarshal(blob, &env); err != nil {
		return nil, fmt.Errorf("decode envelope v2: %w", err)
	}
	return &env, nil
}

// putVoucherV2 is PUT /sessions/{sid}/encauth for a voucher v2.
func (s *Store) putVoucherV2(w http.ResponseWriter, r *http.Request, userID, sid string, payload []byte, req *putVoucherRequest, issuer *tokens.Issuer) {
	psid, err := voucherV2SID(payload)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "invalid payload cbor: "+err.Error())
		return
	}
	if psid != sid {
		httpErr(w, http.StatusBadRequest, "payload sid mismatch")
		return
	}
	if sess, err := s.Get(sid); err == nil && !signedInTo(w, r, sess.ClientID) {
		return
	}
	env, err := s.PutEncAuthV2(userID, req.AppID, payload, req.HolderSigs, req.Host, issuer)
	if err != nil {
		log.Printf("sessions/encauth: voucher v2 refused for sid %s on %s: %v", sid, req.Host, err)
		if errors.Is(err, ErrRevoked) {
			httpErr(w, http.StatusGone, err.Error())
			return
		}
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, env)
}

// putVoucherRequest is the body of a voucher upload of either version.
type putVoucherRequest struct {
	V          uint8        `json:"v"`
	Payload    string       `json:"payload"`
	HwSig      string       `json:"hw_sig"`      // version 1
	HolderSigs []VoucherSig `json:"holder_sigs"` // version 2
	Host       string       `json:"host"`
	AppID      string       `json:"app_id"`
}

// voucherBodyLimit bounds a voucher upload: a version 2 voucher with an
// ML-DSA-65 key and signature is about 9 KB in base64url.
const voucherBodyLimit = 32 * 1024

// voucherV2SID is the session a voucher v2 payload names, for the routes that
// check it against the path before the full check.
func voucherV2SID(payload []byte) (string, error) {
	p, err := DecodeVoucherV2(payload)
	if err != nil {
		return "", err
	}
	return p.SID, nil
}
