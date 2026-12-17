// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"
)

// The voucher key signs what makes a sealed-session voucher usable, and
// nothing else. It is a key beside the token key and never replaces it: the
// token key signs every token, and its scalar is what the derivation root of
// an IdP older than the root was copied from (derivation_root.go).

// EncAuthBindTyp is the JOSE typ of the statement that ties one use of a
// voucher to one SDK key, and EncAuthBindAudience its audience. Neither is
// used for anything else, so the statement is a credential nowhere.
const (
	EncAuthBindTyp      = "encauth-bind+jwt"
	EncAuthBindAudience = "privasys-encauth-bind"
	// EncAuthBindTTL bounds how long the statement can be used.
	EncAuthBindTTL = 5 * time.Minute
)

// ErrNoVoucherKey is returned when no voucher key is configured.
var ErrNoVoucherKey = errors.New("no voucher key is configured")

// UseVoucherKey loads the voucher key from keyPath and returns its key ID. The
// key is then published in the JWKS, after the token key. With first it is
// published before the token key, and signs vouchers too: first is set by the
// rollout plan, once every runtime accepts both keys.
//
// A missing key is created only while it is second. Once it is first, every
// voucher depends on it, and a lost file must stop the start.
func (iss *Issuer) UseVoucherKey(keyPath string, first bool) (kid string, err error) {
	if first {
		if _, err := os.Stat(keyPath); err != nil {
			return "", fmt.Errorf("voucher key: %w", err)
		}
	}
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("voucher key: %w", err)
	}
	if key.Equal(iss.privateKey) {
		return "", errors.New("the voucher key is the token key")
	}
	iss.voucherKey, iss.voucherFirst = key, first
	return keyIDOf(&key.PublicKey), nil
}

// publishedKeys are the public keys of the JWKS, in order.
func (iss *Issuer) publishedKeys() []*ecdsa.PublicKey {
	var keys []*ecdsa.PublicKey
	switch {
	case iss.voucherKey == nil:
		keys = []*ecdsa.PublicKey{&iss.privateKey.PublicKey}
	case iss.voucherFirst:
		keys = []*ecdsa.PublicKey{&iss.voucherKey.PublicKey, &iss.privateKey.PublicKey}
	default:
		keys = []*ecdsa.PublicKey{&iss.privateKey.PublicKey, &iss.voucherKey.PublicKey}
	}
	// The other token keys come last: the order of the IdP's own keys is
	// what the voucher rollout relies on.
	return append(keys, iss.otherTokenKeys...)
}

// SignVoucher signs a voucher's bytes (ES256, the raw 64-byte R||S) with the
// first published key.
func (iss *Issuer) SignVoucher(msg []byte) ([]byte, error) {
	if iss.voucherKey != nil && iss.voucherFirst {
		return signRaw(iss.voucherKey, msg)
	}
	return signRaw(iss.privateKey, msg)
}

// SignVoucherV2 countersigns a voucher of version 2 (ES256, the raw 64-byte
// R||S) with the voucher key and names it. Its verifiers choose the key by that
// id, never by its place in the key set. Without a voucher key there is no
// version 2: the token key never takes this second purpose.
func (iss *Issuer) SignVoucherV2(msg []byte) (sig []byte, kid string, err error) {
	if iss.voucherKey == nil {
		return nil, "", ErrNoVoucherKey
	}
	key := iss.voucherKey
	sig, err = signRaw(key, msg)
	if err != nil {
		return nil, "", err
	}
	return sig, keyIDOf(&key.PublicKey), nil
}

// IssueEncAuthBind states that the voucher with this payload may be used on
// session sid with the SDK key sdkPub, for a few minutes. sdkPub is the raw
// public key the frame sends: P-256 SEC1 uncompressed for wire v2, X-Wing for
// wire v3; the statement holds only its hash.
//
// It also says which site opened the session: cid, the client the session
// belongs to, and org, the page origin the sign-in frame served, checked
// against that client's registered origins (empty when an older frame named
// none). The relay hands both to the app (plans/sealed-session-site.md).
func (iss *Issuer) IssueEncAuthBind(sid string, voucherPayload, sdkPub []byte, cid, org string) (string, error) {
	if iss.voucherKey == nil {
		return "", ErrNoVoucherKey
	}
	if sid == "" || len(voucherPayload) == 0 || len(sdkPub) == 0 {
		return "", errors.New("encauth bind: incomplete")
	}
	if cid == "" {
		return "", errors.New("encauth bind: no client")
	}
	now := time.Now()
	claims := map[string]interface{}{
		"iss": iss.issuerURL,
		"aud": EncAuthBindAudience,
		"sid": sid,
		"vch": sha256b64(voucherPayload),
		"spk": sha256b64(sdkPub),
		"cid": cid,
		"iat": now.Unix(),
		"exp": now.Add(EncAuthBindTTL).Unix(),
	}
	if org != "" {
		claims["org"] = org
	}
	return signTypWith(iss.voucherKey, claims, EncAuthBindTyp)
}

func sha256b64(b []byte) string {
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// publishes reports whether pub is the token key or the voucher key.
func (iss *Issuer) publishes(pub *ecdsa.PublicKey) bool {
	if pub.Equal(&iss.privateKey.PublicKey) {
		return true
	}
	return iss.voucherKey != nil && pub.Equal(&iss.voucherKey.PublicKey)
}
