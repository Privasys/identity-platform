// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

// The subject root.
//
// The derivation root holds the first token key's scalar, whose public key
// was published, so a future quantum computer could recompute every subject
// derived from it and link a person across sites. The subject root is 32
// random bytes that equal no key: the subjects of every client given its own
// sector since it exists are derived from it (subject.go, label v2). The
// clients that already had their own subjects stay on the derivation root.
//
// It is never created here: Bertrand makes it, and its offline copy, before
// the first start that uses it. Like the derivation root, the database
// records its check value at first use; from then on a missing file or
// another root stops the start. Lose it and every v2 subject changes.

// SubjectRootSource says what the start found.
type SubjectRootSource string

const (
	// SubjectRootLoaded: the file was there and matches.
	SubjectRootLoaded SubjectRootSource = "loaded"
	// SubjectRootAbsent: no file, none required and none recorded. Clients
	// on the subject root get no subject, and no client can be given its
	// own sector (clients.Registry refuses).
	SubjectRootAbsent SubjectRootSource = "absent"
)

// SubjectRootCheckStore keeps the subject root's check value. Record never
// replaces a recorded value.
type SubjectRootCheckStore interface {
	SubjectRootCheck() (check string, ok bool, err error)
	RecordSubjectRootCheck(check string) error
}

// subjectRootCheckLabel differs from the derivation root's, so the two
// roots' check values can never be mistaken for one another.
const subjectRootCheckLabel = "privasys-idp subject-root check v1"

func subjectRootCheck(root []byte) string {
	mac := hmac.New(sha256.New, root)
	mac.Write([]byte(subjectRootCheckLabel))
	return hex.EncodeToString(mac.Sum(nil))
}

// UseSubjectRoot loads the subject root from path. It refuses a root equal
// to the derivation root, the token key's scalar or any of `otherKeys` (the
// scalars of the IdP's other private keys, such as the WIA key). Call it
// after UseDerivationRoot.
func (iss *Issuer) UseSubjectRoot(path string, required bool, checks SubjectRootCheckStore, otherKeys ...[]byte) (SubjectRootSource, error) {
	if checks == nil {
		return "", errors.New("subject root: no store for its check value")
	}
	recorded, hasRecord, err := checks.SubjectRootCheck()
	if err != nil {
		return "", fmt.Errorf("subject root: %w", err)
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
	case !os.IsNotExist(err):
		return "", fmt.Errorf("subject root: %w", err)
	case hasRecord:
		return "", fmt.Errorf("subject root: %s is missing, and this database's v2 subjects were derived from it; restore the file, it is never created", path)
	case required:
		return "", fmt.Errorf("subject root: %s is missing and it is required", path)
	default:
		return SubjectRootAbsent, nil
	}
	root, err := parseDerivationRoot(data)
	if err != nil {
		return "", fmt.Errorf("subject root %s: %w", path, err)
	}
	refused := append([][]byte{iss.derivationRoot, iss.privateKey.D.FillBytes(make([]byte, derivationRootSize))}, otherKeys...)
	for _, k := range refused {
		if len(k) > 0 && bytes.Equal(root, k) {
			return "", fmt.Errorf("subject root %s equals one of the IdP's keys or its derivation root; make a new one", path)
		}
	}
	check := subjectRootCheck(root)
	if !hasRecord {
		if err := checks.RecordSubjectRootCheck(check); err != nil {
			return "", fmt.Errorf("subject root: %w", err)
		}
	} else if !hmac.Equal([]byte(check), []byte(recorded)) {
		return "", fmt.Errorf("subject root %s is not the root this database's v2 subjects were derived from", path)
	}
	iss.subjectRoot = root
	return SubjectRootLoaded, nil
}

// SubjectRootLoaded reports whether clients can be on the subject root.
func (iss *Issuer) SubjectRootLoaded() bool { return iss.subjectRoot != nil }

// KeyScalarOf reads the P-256 private key in a PEM file and returns its
// scalar, never creating the file. A missing file gives nil, no error.
func KeyScalarOf(path string) ([]byte, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	key, err := loadOrCreateKey(path)
	if err != nil {
		return nil, err
	}
	return key.D.FillBytes(make([]byte, derivationRootSize)), nil
}
