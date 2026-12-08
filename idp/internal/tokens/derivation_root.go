// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The derivation root.
//
// The per-app subjects and the IdP's other derived secrets (DeriveSecret) used
// to be derived from the private scalar of the token key. The token key could
// therefore never be replaced: a new key would have given every person a new
// subject at every app, and no app could have told who was who.
//
// They are now derived from a root of their own, 32 bytes kept in a file
// beside the token key. On an IdP that already has a token key, the file is
// created holding that key's scalar, so every subject and every derived secret
// stays exactly what it was. From then on the token key can be replaced, by
// another key or another algorithm, and the root stays.
//
// The file is as precious as the token key was for this purpose: lose it and
// every subject changes. It is kept offline with the signing keys. Until the
// token key it was copied from is retired, it is also as secret as that key.

// derivationRootSize is the size of the root in bytes.
const derivationRootSize = 32

// DerivationRootSource says where the root in use came from.
type DerivationRootSource string

const (
	// DerivationRootLoaded: the file was there.
	DerivationRootLoaded DerivationRootSource = "loaded"
	// DerivationRootFromTokenKey: the file was created from the scalar of a
	// token key that was already there.
	DerivationRootFromTokenKey DerivationRootSource = "created from the token key"
	// DerivationRootNew: the file was created at random, with a token key
	// made in the same start.
	DerivationRootNew DerivationRootSource = "created new"
)

// RootCheckStore keeps the check value of the derivation root, in the IdP's
// database: which root the subjects this database knows were derived from.
// RecordDerivationRootCheck never replaces a recorded value.
type RootCheckStore interface {
	DerivationRootCheck() (check string, ok bool, err error)
	RecordDerivationRootCheck(check string) error
}

// derivationRootCheckLabel is the message of the check value.
const derivationRootCheckLabel = "privasys-idp derivation-root check v1"

// derivationRootCheck is the check value of a root: a MAC keyed by the root,
// never a plain hash of it, so the database row tells nothing about the root.
func derivationRootCheck(root []byte) string {
	mac := hmac.New(sha256.New, root)
	mac.Write([]byte(derivationRootCheckLabel))
	return hex.EncodeToString(mac.Sum(nil))
}

// UseDerivationRoot loads the derivation root from path, or creates it there.
//
// Two guards keep an IdP from ever starting with another root than the one
// its subjects came from, which would give every person a new subject:
//
//   - The database records a check value of the root when it is first used.
//     From then on a root that does not match it stops the start, and so does
//     a missing file: it is never created again. This holds whatever the
//     configuration says, and it catches a root restored from the wrong place.
//   - With required, a missing file stops the start even when the database
//     records nothing (a database that was itself lost and started empty).
//     Set it as soon as the file exists and has been copied offline, and
//     always before the token key is replaced.
func (iss *Issuer) UseDerivationRoot(path string, required bool, checks RootCheckStore) (DerivationRootSource, error) {
	if checks == nil {
		return "", errors.New("derivation root: no store for its check value")
	}
	recorded, hasRecord, err := checks.DerivationRootCheck()
	if err != nil {
		return "", fmt.Errorf("derivation root: %w", err)
	}

	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		root, err := parseDerivationRoot(data)
		if err != nil {
			return "", fmt.Errorf("derivation root %s: %w", path, err)
		}
		check := derivationRootCheck(root)
		if !hasRecord {
			// The file was there before the database knew it (a start cut
			// short after the file was written, or a root put in place by
			// hand). This root is the one from now on.
			if err := checks.RecordDerivationRootCheck(check); err != nil {
				return "", fmt.Errorf("derivation root: %w", err)
			}
		} else if !hmac.Equal([]byte(check), []byte(recorded)) {
			return "", fmt.Errorf("derivation root %s is not the root this database's subjects were derived from", path)
		}
		iss.derivationRoot = root
		return DerivationRootLoaded, nil
	case !os.IsNotExist(err):
		return "", fmt.Errorf("derivation root: %w", err)
	case hasRecord:
		return "", fmt.Errorf("derivation root: %s is missing, and this database's subjects were derived from a root; restore the file, it is never created again", path)
	case required:
		return "", fmt.Errorf("derivation root: %s is missing and it is required", path)
	}

	root := make([]byte, derivationRootSize)
	source := DerivationRootFromTokenKey
	if iss.keyCreated {
		// A new IdP: nothing was ever derived from the token key, so the root
		// starts unrelated to it.
		source = DerivationRootNew
		if _, err := rand.Read(root); err != nil {
			return "", fmt.Errorf("derivation root: %w", err)
		}
	} else {
		iss.privateKey.D.FillBytes(root)
	}
	// The file first: a start cut short between the two leaves a file with no
	// record, which the next start adopts. The other order would leave a
	// record with no file, which stops every start.
	if err := writeDerivationRoot(path, root); err != nil {
		return "", fmt.Errorf("derivation root: %w", err)
	}
	if err := checks.RecordDerivationRootCheck(derivationRootCheck(root)); err != nil {
		return "", fmt.Errorf("derivation root: %w", err)
	}
	iss.derivationRoot = root
	return source, nil
}

// parseDerivationRoot reads the file's content: 64 hexadecimal digits and an
// optional line end.
func parseDerivationRoot(data []byte) ([]byte, error) {
	root, err := hex.DecodeString(string(bytes.TrimSpace(data)))
	if err != nil || len(root) != derivationRootSize {
		return nil, errors.New("not 32 bytes in hexadecimal")
	}
	if bytes.Equal(root, make([]byte, derivationRootSize)) {
		return nil, errors.New("all zero")
	}
	return root, nil
}

// writeDerivationRoot writes the file whole or not at all, readable by its
// owner only: a start cut short must never leave half a root for the next one
// to load.
func writeDerivationRoot(path string, root []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".derivation-root-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(hex.EncodeToString(root) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
