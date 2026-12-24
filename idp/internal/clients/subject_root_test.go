// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package clients

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
	"github.com/Privasys/idp/internal/tokens"
)

// Without a subject root, no path gives a client its own subjects: the
// library calls, the admin registration (with and without an id) and the
// operator's subject mode all refuse, and nothing is created on the way.
func TestNoOwnSectorWithoutASubjectRoot(t *testing.T) {
	reg := newTestRegistry(t)
	reg.SetSubjectRootLoaded(false)

	if _, err := reg.Register("Site", []string{"https://s/cb"}, "", []string{"email"}); !errors.Is(err, ErrNoSubjectRoot) {
		t.Fatalf("Register: %v", err)
	}
	if _, err := reg.RegisterWithID("first-party", "FP", []string{"https://f/cb"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.GiveOwnSector("first-party"); !errors.Is(err, ErrNoSubjectRoot) {
		t.Fatalf("GiveOwnSector: %v", err)
	}
	if _, err := reg.ProspectiveSubjectSector("first-party"); !errors.Is(err, ErrNoSubjectRoot) {
		t.Fatalf("ProspectiveSubjectSector: %v", err)
	}

	register := HandleRegister(reg, "admin")
	for _, body := range []string{
		`{"client_id":"named","client_name":"N","redirect_uris":["https://n/cb"],"required_attributes":["email"]}`,
		`{"client_name":"Anon","redirect_uris":["https://a/cb"],"required_attributes":["email"]}`,
	} {
		req := httptest.NewRequest("POST", "/clients", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer admin")
		rec := httptest.NewRecorder()
		register(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("registration without a subject root: %d", rec.Code)
		}
	}
	if _, err := reg.Get("named"); err == nil {
		t.Fatal("a client was created although it could not be given its own subjects")
	}

	mode := HandleSetSubjectMode(reg, "admin")
	req := httptest.NewRequest("POST", "/clients/first-party/subject", strings.NewReader(`{"mode":"own"}`))
	req.SetPathValue("id", "first-party")
	req.Header.Set("Authorization", "Bearer admin")
	rec := httptest.NewRecorder()
	mode(rec, req)
	if rec.Code != http.StatusServiceUnavailable || reg.SectorOf("first-party") != "" {
		t.Fatalf("subject mode own without a subject root: %d, sector %q", rec.Code, reg.SectorOf("first-party"))
	}
}

// Every path that gives a client its own sector puts it on the subject root.
func TestEveryOwnSectorIsOnTheSubjectRoot(t *testing.T) {
	reg := newTestRegistry(t)
	onV2 := func(id string) {
		t.Helper()
		c, err := reg.Get(id)
		if err != nil || c.SubjectRoot != "v2" || c.Sector != id || reg.SectorOf(id) != tokens.SectorOnSubjectRoot(id) {
			t.Fatalf("%s: %+v %v, sector %q", id, c, err, reg.SectorOf(id))
		}
	}
	c, err := reg.Register("Site", []string{"https://s/cb"}, "", []string{"email"})
	if err != nil {
		t.Fatal(err)
	}
	onV2(c.ClientID)

	register := HandleRegister(reg, "admin")
	req := httptest.NewRequest("POST", "/clients", strings.NewReader(
		`{"client_id":"named","client_name":"N","redirect_uris":["https://n/cb"],"required_attributes":["email"]}`))
	req.Header.Set("Authorization", "Bearer admin")
	rec := httptest.NewRecorder()
	register(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register: %d", rec.Code)
	}
	onV2("named")

	if _, err := reg.RegisterWithID("moved", "M", []string{"https://m/cb"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	mode := HandleSetSubjectMode(reg, "admin")
	req = httptest.NewRequest("POST", "/clients/moved/subject", strings.NewReader(`{"mode":"own"}`))
	req.SetPathValue("id", "moved")
	req.Header.Set("Authorization", "Bearer admin")
	rec = httptest.NewRecorder()
	mode(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mode own: %d", rec.Code)
	}
	onV2("moved")

	// An origin client is on the subject root too.
	if s := reg.SectorOf("origin:https://shop.example"); s != tokens.SectorOnSubjectRoot("origin:https://shop.example") {
		t.Fatalf("origin sector %q", s)
	}
}

// A client id is printable text, so it can never carry the sector marker.
func TestClientIDsArePrintable(t *testing.T) {
	reg := newTestRegistry(t)
	for _, id := range []string{"", "a\x00v2\x00b", "\x00v2\x00x", "tab\tid"} {
		if _, err := reg.RegisterWithID(id, "x", []string{"https://x/cb"}, "", []string{"email"}); err == nil {
			t.Errorf("id %q was accepted", id)
		}
	}
}

// The migration: a client that had its own sector before the column existed
// is pinned to the derivation root, so its sector string, and therefore every
// subject it sees, is exactly what it was. The column takes v1 or v2 only.
func TestMigrationPinsExistingOwnSectorsToV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idp.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE clients (client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, client_secret TEXT NOT NULL DEFAULT '', redirect_uris TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, sector TEXT NOT NULL DEFAULT '')`,
		`INSERT INTO clients (client_id, client_name, redirect_uris, sector) VALUES ('globaml', 'GlobAML', '[]', 'globaml'), ('portal', 'Portal', '[]', '')`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	old.Close()

	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := NewRegistry(db)
	reg.SetSubjectRootLoaded(true)
	if s := reg.SectorOf("globaml"); s != "globaml" {
		t.Fatalf("an existing own-sector client moved: sector %q", s)
	}
	if c, _ := reg.Get("globaml"); c == nil || c.SubjectRoot != "v1" {
		t.Fatalf("not pinned to v1: %+v", c)
	}
	if s := reg.SectorOf("portal"); s != "" {
		t.Fatalf("a shared client changed: %q", s)
	}
	if _, err := db.Exec(`UPDATE clients SET subject_root = 'v3' WHERE client_id = 'globaml'`); err == nil {
		t.Fatal("the column took a root that is not v1 or v2")
	}
	if _, err := db.Exec(`UPDATE clients SET subject_root = NULL WHERE client_id = 'globaml'`); err == nil {
		t.Fatal("the column took no root")
	}
}

// The re-key mapping an operator takes before a move equals the subjects the
// client sees after it; clients the registry does not know (spend: and API
// key pseudo-clients) stay in the shared sector, unchanged.
func TestProspectiveSubjectsEqualTheSubjectsAfterTheMove(t *testing.T) {
	reg := newTestRegistry(t)
	dir := t.TempDir()
	iss, err := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	root := make([]byte, 32)
	_, _ = rand.Read(root)
	rootPath := filepath.Join(dir, "subject-root.key")
	if err := os.WriteFile(rootPath, []byte(hex.EncodeToString(root)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseSubjectRoot(rootPath, true, reg.db); err != nil {
		t.Fatal(err)
	}

	if _, err := reg.RegisterWithID("drive", "Drive", []string{"https://d/cb"}, "", []string{"email"}); err != nil {
		t.Fatal(err)
	}
	before := iss.SubjectFor("acct-1", reg.SectorOf("drive"))
	if before != "acct-1" {
		t.Fatalf("a shared client's subject: %q", before)
	}
	prospective, err := reg.ProspectiveSubjectSector("drive")
	if err != nil {
		t.Fatal(err)
	}
	planned := iss.SubjectFor("acct-1", prospective)
	if err := reg.GiveOwnSector("drive"); err != nil {
		t.Fatal(err)
	}
	after := iss.SubjectFor("acct-1", reg.SectorOf("drive"))
	if planned == "" || planned != after || after == "acct-1" {
		t.Fatalf("planned %q, after %q", planned, after)
	}

	// The pseudo-clients, and no client at all, see the account; any other id
	// the registry does not hold (a deleted client, a made-up one) gets no
	// subject, so no token: never the account id by default.
	for _, id := range []string{"", "spend:0123456789abcdef0123456789abcdef", "api-key", "app-key", "privasys-wallet"} {
		if s := reg.SectorOf(id); s != "" {
			t.Errorf("%q: sector %q", id, s)
		}
		if got := iss.SubjectFor("acct-1", reg.SectorOf(id)); got != "acct-1" {
			t.Errorf("%q: subject %q changed", id, got)
		}
	}
	for _, id := range []string{"nobody", "register", "spend", "api-keys", "Privasys-wallet"} {
		if s := reg.SectorOf(id); s != tokens.UnusableSector {
			t.Errorf("%q: sector %q, want unusable", id, s)
		}
		if got := iss.SubjectFor("acct-1", reg.SectorOf(id)); got != "" {
			t.Errorf("%q: subject %q, want none", id, got)
		}
		if _, err := reg.ProspectiveSubjectSector(id); err == nil {
			t.Errorf("%q: a mapping was given for a client that does not exist", id)
		}
	}
}

// A client that has its own subjects is never moved by the subject mode: mode
// own on a pinned v1 client (GlobAML, DAR) or on a v2 client is refused with
// nothing written, so every subject it sees stays byte-identical; moving one
// to the shared sector needs rekey, never silently.
func TestOwnClientsAreNeverMovedSilently(t *testing.T) {
	reg := newTestRegistry(t)
	dir := t.TempDir()
	iss, err := tokens.NewIssuer(filepath.Join(dir, "k.pem"), "https://privasys.id")
	if err != nil {
		t.Fatal(err)
	}
	root := make([]byte, 32)
	_, _ = rand.Read(root)
	rootPath := filepath.Join(dir, "subject-root.key")
	if err := os.WriteFile(rootPath, []byte(hex.EncodeToString(root)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.UseSubjectRoot(rootPath, true, reg.db); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"pinned", "newer"} {
		if _, err := reg.RegisterWithID(id, id, []string{"https://" + id + "/cb"}, "", []string{"email"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := pinV1Sector(reg.db, "pinned", "pinned"); err != nil {
		t.Fatal(err)
	}
	if err := reg.GiveOwnSector("newer"); err != nil {
		t.Fatal(err)
	}
	mode := HandleSetSubjectMode(reg, "admin")
	set := func(id, body string) int {
		req := httptest.NewRequest("POST", "/clients/"+id+"/subject", strings.NewReader(body))
		req.SetPathValue("id", id)
		req.Header.Set("Authorization", "Bearer admin")
		rec := httptest.NewRecorder()
		mode(rec, req)
		return rec.Code
	}
	state := func(id string) (string, string, string) {
		c, err := reg.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		return c.Sector, c.SubjectRoot, iss.SubjectFor("acct-1", reg.SectorOf(id))
	}
	for _, id := range []string{"pinned", "newer"} {
		s0, r0, sub0 := state(id)
		if errors.Is(reg.GiveOwnSector(id), ErrAlreadyOwn) == false {
			t.Fatalf("%s: GiveOwnSector on an own client was not refused", id)
		}
		if code := set(id, `{"mode":"own"}`); code != http.StatusConflict {
			t.Fatalf("%s: mode own again: %d", id, code)
		}
		if code := set(id, `{"mode":"legacy-shared"}`); code != http.StatusConflict {
			t.Fatalf("%s: legacy-shared without rekey: %d", id, code)
		}
		if s, r, sub := state(id); s != s0 || r != r0 || sub != sub0 || sub == "" {
			t.Fatalf("%s moved: %q %q %q, was %q %q %q", id, s, r, sub, s0, r0, sub0)
		}
	}
	if _, r, _ := state("pinned"); r != "v1" {
		t.Fatalf("the pinned client left v1: %s", r)
	}
	// Deliberately, with rekey: shared, then (another re-key) on v2.
	if code := set("pinned", `{"mode":"legacy-shared","rekey":true}`); code != http.StatusOK {
		t.Fatalf("legacy-shared with rekey: %d", code)
	}
	if s, _, sub := state("pinned"); s != "" || sub != "acct-1" {
		t.Fatalf("not shared after rekey: %q %q", s, sub)
	}
	if code := set("nobody", `{"mode":"legacy-shared"}`); code != http.StatusNotFound {
		t.Fatalf("an unknown client: %d", code)
	}
}

// No client can be registered under a pseudo-client's name or the spend
// prefix (it would see the account whatever its row says), nor as an origin
// client: by RegisterWithID and by the admin registration with an id.
// Register makes its own random hex ids, which can be neither.
func TestReservedClientIDsAreRefused(t *testing.T) {
	reg := newTestRegistry(t)
	register := HandleRegister(reg, "admin")
	for _, id := range []string{"api-key", "app-key", "privasys-wallet", "spend:", "spend:0123456789abcdef0123456789abcdef", "origin:https://shop.example"} {
		if _, err := reg.RegisterWithID(id, "x", []string{"https://x/cb"}, "", []string{"email"}); err == nil {
			t.Errorf("RegisterWithID(%q) was accepted", id)
		}
		body := `{"client_id":` + strconv.Quote(id) + `,"client_name":"X","redirect_uris":["https://x/cb"],"required_attributes":["email"]}`
		req := httptest.NewRequest("POST", "/clients", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer admin")
		rec := httptest.NewRecorder()
		register(rec, req)
		if rec.Code == http.StatusCreated {
			t.Errorf("admin registration of %q was accepted", id)
		}
		var n int
		_ = reg.db.QueryRow("SELECT COUNT(*) FROM clients WHERE client_id = ?", id).Scan(&n)
		if n != 0 {
			t.Errorf("%q was stored", id)
		}
	}
	c, err := reg.Register("Site", []string{"https://s/cb"}, "", []string{"email"})
	if err != nil || isSharedPseudoClient(c.ClientID) || IsOriginClientID(c.ClientID) {
		t.Fatalf("Register: %v %v", c, err)
	}
}
