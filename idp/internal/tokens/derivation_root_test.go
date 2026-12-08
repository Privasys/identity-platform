// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// vectorScalar is the private scalar of the test signing key of the vectors
// below. It is a test value and signs nothing anywhere.
func vectorScalar() []byte {
	d := sha256.Sum256([]byte("privasys-idp test vector: signing scalar"))
	return d[:]
}

// writeKeyWithScalar writes a P-256 private key with the given scalar as a
// PEM file, in the form the IdP's key files have.
func writeKeyWithScalar(t *testing.T, path string, scalar []byte) {
	t.Helper()
	k, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The values an IdP with the token key above derived BEFORE the derivation
// root existed, taken from that code (commit caf9ebb0). They must never
// change: a different subject is a different person to every app.
const (
	vectorSubSiteA = "-WrQ1pX5zNoJT4tLNxSWsIHTxJtdgPlAeihBEyrYyV8"                      // SubjectFor("acct-1", "site-a")
	vectorSubDemo  = "EhIEbizrtL_ki3YITZGKDFDGj2WWCirdX_ZK0scZS4s"                      // SubjectFor("3f0c1c1e-6f1b-4a57-9d55-0a4b6f6d2f10", "app:demo")
	vectorScalarHx = "d2dc9f403fc7c3f6f47988c3791dcc92027dd4ec09d089a00eca43047946523f" // the scalar itself
)

var vectorSecrets = map[string]string{
	"pairwise-subject":     "b740fbb808c4f74b5447b1e0b1221c48acb782a334c186b7cc6b1c94f70abb0d",
	"frame-nonce/v1":       "3d5587d99665b3e6b7ddb7692e44999390b836c6727220620af9187537c4f322",
	"notify-mute":          "e0f41106e9516336bc648536e98d08e67601c485de231b0ea2dbebc6ea8486f0",
	"credential-tombstone": "9cfef9bed4729eb3662b99fb292d036a71272d5efa346a6a0c91bd6253c15492",
}

func checkVectors(t *testing.T, iss *Issuer, when string) {
	t.Helper()
	if got := iss.SubjectFor("acct-1", "site-a"); got != vectorSubSiteA {
		t.Errorf("%s: subject = %q, want %q", when, got, vectorSubSiteA)
	}
	if got := iss.SubjectFor("3f0c1c1e-6f1b-4a57-9d55-0a4b6f6d2f10", "app:demo"); got != vectorSubDemo {
		t.Errorf("%s: subject = %q, want %q", when, got, vectorSubDemo)
	}
	for purpose, want := range vectorSecrets {
		if got := hex.EncodeToString(iss.DeriveSecret(purpose)); got != want {
			t.Errorf("%s: DeriveSecret(%q) = %s, want %s", when, purpose, got, want)
		}
	}
}

// An IdP that has a token key keeps every subject and every derived secret:
// with no root, when the root is first created, at the next start, and after
// the token key has been replaced by another.
func TestDerivationRootKeepsEverySubject(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	writeKeyWithScalar(t, keyPath, vectorScalar())

	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	checkVectors(t, iss, "no root")

	source, err := iss.UseDerivationRoot(rootPath, false, checks)
	if err != nil || source != DerivationRootFromTokenKey {
		t.Fatalf("first start: %q, %v", source, err)
	}
	checkVectors(t, iss, "root just created")
	data, err := os.ReadFile(rootPath)
	if err != nil || string(data) != vectorScalarHx+"\n" {
		t.Fatalf("root file = %q, %v", data, err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(rootPath); info.Mode().Perm() != 0o600 {
			t.Fatalf("root file mode = %v, want 0600", info.Mode().Perm())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".derivation-root-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}

	// The next start, now with the root required.
	iss, err = NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if source, err := iss.UseDerivationRoot(rootPath, true, checks); err != nil || source != DerivationRootLoaded {
		t.Fatalf("second start: %q, %v", source, err)
	}
	checkVectors(t, iss, "root loaded")

	// The token key is replaced. Tokens are signed by the new key; subjects
	// and derived secrets are what they were.
	oldKid := iss.keyID
	other := sha256.Sum256([]byte("privasys-idp test vector: the next signing scalar"))
	writeKeyWithScalar(t, keyPath, other[:])
	iss, err = NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if iss.keyID == oldKid {
		t.Fatal("the token key was not replaced")
	}
	if _, err := iss.UseDerivationRoot(rootPath, true, checks); err != nil {
		t.Fatal(err)
	}
	checkVectors(t, iss, "token key replaced")
}

// Once the root is required, a lost file stops the start. Without that, the
// IdP would start again from the scalar of its current token key and give
// every person a new subject.
func TestDerivationRootRequiredAndMissing(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	writeKeyWithScalar(t, keyPath, vectorScalar())
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseDerivationRoot(rootPath, true, checks); err == nil {
		t.Fatal("a required root that is missing was accepted")
	}
	if _, err := os.Stat(rootPath); !os.IsNotExist(err) {
		t.Fatal("a required root that is missing was created")
	}
}

// A root file that is not a whole root stops the start; it is never replaced.
func TestDerivationRootRefusesADamagedFile(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	writeKeyWithScalar(t, keyPath, vectorScalar())
	for name, content := range map[string]string{
		"empty":     "",
		"short":     vectorScalarHx[:62] + "\n",
		"long":      vectorScalarHx + "00\n",
		"not hex":   strings.Repeat("z", 64) + "\n",
		"all zero":  strings.Repeat("0", 64) + "\n",
		"two lines": vectorScalarHx + "\n" + vectorScalarHx + "\n",
	} {
		if err := os.WriteFile(rootPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		iss, err := NewIssuer(keyPath, "https://privasys.id")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := iss.UseDerivationRoot(rootPath, false, checks); err == nil {
			t.Errorf("%s: a damaged root file was accepted", name)
		}
		if got, _ := os.ReadFile(rootPath); string(got) != content {
			t.Errorf("%s: the damaged root file was rewritten", name)
		}
	}
}

// A new IdP, whose token key is made in the same start, gets a root unrelated
// to that key.
func TestDerivationRootOfANewIdP(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	source, err := iss.UseDerivationRoot(rootPath, false, checks)
	if err != nil || source != DerivationRootNew {
		t.Fatalf("new IdP: %q, %v", source, err)
	}
	scalar := hex.EncodeToString(iss.privateKey.D.FillBytes(make([]byte, 32)))
	data, _ := os.ReadFile(rootPath)
	if len(data) != 65 || strings.TrimSpace(string(data)) == scalar {
		t.Fatalf("root of a new IdP: %d bytes, equal to the token key's scalar: %t", len(data), strings.TrimSpace(string(data)) == scalar)
	}
	sub := iss.SubjectFor("acct-1", "site-a")

	// The next start loads the same root.
	iss, err = NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if source, err := iss.UseDerivationRoot(rootPath, false, checks); err != nil || source != DerivationRootLoaded {
		t.Fatalf("second start: %q, %v", source, err)
	}
	if iss.SubjectFor("acct-1", "site-a") != sub {
		t.Fatal("a new IdP's subjects changed at its second start")
	}
}

// memChecks is a RootCheckStore in memory, with the database's rule: a
// recorded value is never replaced.
type memChecks struct{ value string }

func (m *memChecks) DerivationRootCheck() (string, bool, error) { return m.value, m.value != "", nil }
func (m *memChecks) RecordDerivationRootCheck(check string) error {
	if m.value != "" {
		return errors.New("a check value is already recorded")
	}
	m.value = check
	return nil
}

// The check value is HMAC-SHA256(root, "privasys-idp derivation-root check
// v1"), in hexadecimal: fixed here so that it can never change unnoticed.
func TestDerivationRootCheckValue(t *testing.T) {
	const want = "0d9299c7f1b59205ed6c1be4f37aaf75a787d7b8dde279dd045c7787961dde64"
	if got := derivationRootCheck(vectorScalar()); got != want {
		t.Fatalf("check value = %s, want %s", got, want)
	}
}

// Once the database has recorded a root, a missing file stops the start and
// is never created again, required or not. Without that, the IdP would start
// again from the scalar of its current token key and give every person a new
// subject.
func TestDerivationRootMissingAfterItWasRecorded(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	writeKeyWithScalar(t, keyPath, vectorScalar())
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseDerivationRoot(rootPath, false, checks); err != nil {
		t.Fatal(err)
	}
	recorded := checks.value

	// The token key is replaced and the root file is lost.
	other := sha256.Sum256([]byte("privasys-idp test vector: the next signing scalar"))
	writeKeyWithScalar(t, keyPath, other[:])
	if err := os.Remove(rootPath); err != nil {
		t.Fatal(err)
	}
	for _, required := range []bool{false, true} {
		iss, err = NewIssuer(keyPath, "https://privasys.id")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := iss.UseDerivationRoot(rootPath, required, checks); err == nil {
			t.Fatalf("required=%t: a start with the recorded root missing was accepted", required)
		}
		if _, err := os.Stat(rootPath); !os.IsNotExist(err) {
			t.Fatalf("required=%t: the missing root was created again", required)
		}
		if iss.derivationRoot != nil || checks.value != recorded {
			t.Fatalf("required=%t: a refused start changed the root or its record", required)
		}
	}

	// The file restored from the offline copy: the start is accepted again and
	// the subjects are what they were.
	if err := os.WriteFile(rootPath, []byte(vectorScalarHx+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if source, err := iss.UseDerivationRoot(rootPath, true, checks); err != nil || source != DerivationRootLoaded {
		t.Fatalf("restored root: %q, %v", source, err)
	}
	checkVectors(t, iss, "root restored")
}

// A root that is not the recorded one stops the start: a file restored from
// the wrong place, or another IdP's.
func TestDerivationRootOtherThanTheRecordedOne(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	writeKeyWithScalar(t, keyPath, vectorScalar())
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseDerivationRoot(rootPath, false, checks); err != nil {
		t.Fatal(err)
	}
	recorded := checks.value

	other := sha256.Sum256([]byte("privasys-idp test vector: another root"))
	wrong := hex.EncodeToString(other[:]) + "\n"
	if err := os.WriteFile(rootPath, []byte(wrong), 0o600); err != nil {
		t.Fatal(err)
	}
	iss, err = NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseDerivationRoot(rootPath, false, checks); err == nil {
		t.Fatal("a root other than the recorded one was accepted")
	}
	if got, _ := os.ReadFile(rootPath); string(got) != wrong {
		t.Fatal("the refused root file was rewritten")
	}
	if iss.derivationRoot != nil || checks.value != recorded {
		t.Fatal("a refused start changed the root or its record")
	}
}

// A root file with no record (a start cut short after the file was written,
// or a root put in place by hand) is adopted and recorded.
func TestDerivationRootFileBeforeItsRecord(t *testing.T) {
	dir := t.TempDir()
	keyPath, rootPath := filepath.Join(dir, "signing-key.pem"), filepath.Join(dir, "derivation-root.key")
	checks := &memChecks{}
	writeKeyWithScalar(t, keyPath, vectorScalar())
	if err := os.WriteFile(rootPath, []byte(vectorScalarHx+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if source, err := iss.UseDerivationRoot(rootPath, true, checks); err != nil || source != DerivationRootLoaded {
		t.Fatalf("%q, %v", source, err)
	}
	if checks.value != derivationRootCheck(vectorScalar()) {
		t.Fatalf("recorded %q", checks.value)
	}
	checkVectors(t, iss, "root adopted")
}
