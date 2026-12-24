// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package tokens

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memSubjectChecks struct {
	check string
	ok    bool
}

func (m *memSubjectChecks) SubjectRootCheck() (string, bool, error) { return m.check, m.ok, nil }
func (m *memSubjectChecks) RecordSubjectRootCheck(c string) error {
	m.check, m.ok = c, true
	return nil
}

// vectorSubjectRoot is a test subject root. It derives nothing anywhere.
func vectorSubjectRoot() []byte {
	d := sha256.Sum256([]byte("privasys-idp test vector: subject root"))
	return d[:]
}

func writeRoot(t *testing.T, path string, root []byte) {
	t.Helper()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(root)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// vectorIssuer is the vector IdP of derivation_root_test.go with its
// derivation root in place, as production is.
func vectorIssuer(t *testing.T, dir string) *Issuer {
	t.Helper()
	keyPath := filepath.Join(dir, "signing-key.pem")
	writeKeyWithScalar(t, keyPath, vectorScalar())
	iss, err := NewIssuer(keyPath, "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseDerivationRoot(filepath.Join(dir, "derivation-root.key"), false, &memChecks{}); err != nil {
		t.Fatal(err)
	}
	return iss
}

// Loading a subject root changes nothing the derivation root derives: every
// v1 subject and every derived secret keeps its vector, the shared sector is
// the account id, and only a sector marked for the subject root is new.
func TestSubjectRootLeavesEveryV1ValueAlone(t *testing.T) {
	dir := t.TempDir()
	iss := vectorIssuer(t, dir)
	path := filepath.Join(dir, "subject-root.key")
	writeRoot(t, path, vectorSubjectRoot())
	if src, err := iss.UseSubjectRoot(path, true, &memSubjectChecks{}); err != nil || src != SubjectRootLoaded {
		t.Fatalf("load: %q, %v", src, err)
	}
	checkVectors(t, iss, "subject root loaded")
	if got := iss.SubjectFor("acct-1", ""); got != "acct-1" {
		t.Fatalf("shared sector = %q", got)
	}

	// v2: its own label, its own key, unrelated to the v1 subject.
	key := DeriveSecretFrom(vectorSubjectRoot(), "pairwise-subject/v2")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("privasys-subject/v2\x00site-a\x00acct-1"))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	got := iss.SubjectFor("acct-1", SectorOnSubjectRoot("site-a"))
	if got != want || got == vectorSubSiteA {
		t.Fatalf("v2 subject = %q, want %q (v1 %q)", got, want, vectorSubSiteA)
	}
	// The same sector name under each root never gives the same value.
	if iss.SubjectFor("acct-1", SectorOnSubjectRoot("site-a")) == iss.SubjectFor("acct-1", "site-a") {
		t.Fatal("v1 and v2 subjects coincide")
	}
}

// SubjectFor fails closed: no subject root, an unusable sector, any marked
// sector it does not know, or no account give "" (and the signer refuses a
// token for it), never the account id.
func TestSubjectForFailsClosed(t *testing.T) {
	dir := t.TempDir()
	iss := vectorIssuer(t, dir)
	for name, sector := range map[string]string{
		"v2 without a subject root": SectorOnSubjectRoot("site-a"),
		"unusable":                  UnusableSector,
		"another marked sector":     "\x00v3\x00site-a",
		"v2 marker alone":           SectorOnSubjectRoot("x")[:len(SectorOnSubjectRoot("x"))-1],
	} {
		if got := iss.SubjectFor("acct-1", sector); got != "" {
			t.Errorf("%s: subject %q", name, got)
		}
	}
	if got := iss.SubjectFor("", "site-a"); got != "" {
		t.Errorf("no account: %q", got)
	}
	if _, err := iss.IssueAccessToken(iss.SubjectFor("acct-1", UnusableSector), "aud", nil, nil); err != ErrEmptySubject {
		t.Fatalf("a token for no subject: %v", err)
	}
	if _, err := iss.IssueAccessToken("acct-1", "aud", nil, nil); err != nil {
		t.Fatalf("a token for a subject: %v", err)
	}
}

// The loader: never creates the file; absent is allowed only when nothing
// requires or recorded it; it refuses a root equal to one of the IdP's
// keys or to the derivation root; and the recorded check binds the file.
func TestSubjectRootLoader(t *testing.T) {
	dir := t.TempDir()
	iss := vectorIssuer(t, dir)
	path := filepath.Join(dir, "subject-root.key")

	if src, err := iss.UseSubjectRoot(path, false, &memSubjectChecks{}); err != nil || src != SubjectRootAbsent || iss.SubjectRootLoaded() {
		t.Fatalf("absent: %q, %v", src, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the loader created a subject root")
	}
	if _, err := iss.UseSubjectRoot(path, true, &memSubjectChecks{}); err == nil {
		t.Fatal("missing and required: started")
	}
	if _, err := iss.UseSubjectRoot(path, false, &memSubjectChecks{check: "x", ok: true}); err == nil {
		t.Fatal("missing after its check was recorded: started")
	}

	other := sha256.Sum256([]byte("privasys-idp test vector: the WIA scalar"))
	for name, root := range map[string][]byte{
		"the derivation root":    iss.derivationRoot,
		"the token key's scalar": vectorScalar(),
		"another key":            other[:],
	} {
		writeRoot(t, path, root)
		if _, err := iss.UseSubjectRoot(path, false, &memSubjectChecks{}, other[:]); err == nil {
			t.Errorf("a subject root equal to %s was accepted", name)
		}
	}

	writeRoot(t, path, vectorSubjectRoot())
	checks := &memSubjectChecks{}
	if _, err := iss.UseSubjectRoot(path, true, checks); err != nil {
		t.Fatal(err)
	}
	if !checks.ok || checks.check == derivationRootCheck(vectorSubjectRoot()) {
		t.Fatal("the subject root's check uses the derivation root's label")
	}
	if checks.check != subjectRootCheck(vectorSubjectRoot()) {
		t.Fatal("check value not recorded")
	}
	another := sha256.Sum256([]byte("privasys-idp test vector: another subject root"))
	writeRoot(t, path, another[:])
	iss2 := vectorIssuer(t, t.TempDir())
	if _, err := iss2.UseSubjectRoot(path, true, checks); err == nil || !strings.Contains(err.Error(), "not the root") {
		t.Fatalf("another root against the recorded check: %v", err)
	}
	if err := os.WriteFile(path, []byte("not hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := iss2.UseSubjectRoot(path, false, &memSubjectChecks{}); err == nil {
		t.Fatal("a damaged file was accepted")
	}
}
