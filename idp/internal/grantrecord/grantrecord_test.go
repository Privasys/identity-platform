// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package grantrecord

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func lines(t *testing.T, path string) []Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Entry
	s := bufio.NewScanner(f)
	for s.Scan() {
		var e Entry
		if err := json.Unmarshal(s.Bytes(), &e); err != nil {
			t.Fatalf("%s: %q", err, s.Text())
		}
		out = append(out, e)
	}
	return out
}

// The record is appended to, across a restart, and only its owner reads it.
func TestTheRecordIsAppendedToAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant-record.jsonl")
	rec, err := Open(path, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	rec.Write(Entry{Outcome: "issued", Account: "a", Audience: "privasys-platform", Roles: []string{"privasys-platform:manager"}, Seconds: 900, Address: "198.51.100.7"})
	rec.Close()
	rec, err = Open(path, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	rec.Write(Entry{Outcome: "refused_key", Account: "a", KeyID: "k", Address: "198.51.100.7"})
	rec.Close()

	got := lines(t, path)
	if len(got) != 2 || got[0].Outcome != "issued" || got[0].Seconds != 900 || got[0].Time.IsZero() || got[1].Outcome != "refused_key" {
		t.Fatalf("%+v", got)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", st.Mode().Perm())
		}
	}
	if _, err := Open(path, 0, 2); err == nil {
		t.Error("no size was accepted")
	}
	if _, err := Open(path, 1, 0); err == nil {
		t.Error("no file kept was accepted")
	}
}

// A full file is set aside, the ones before move along, and the oldest beyond
// those kept goes. No entry is cut.
func TestAFullRecordIsSetAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant-record.jsonl")
	at := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	one, _ := json.Marshal(Entry{Time: at, Outcome: "issued", Account: "a00", Address: "198.51.100.7"})
	size := int64(len(one)+1)*3 + 10 // three entries a file
	rec, err := Open(path, size, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		rec.Write(Entry{Time: at, Outcome: "issued", Account: fmt.Sprintf("a%02d", i), Address: "198.51.100.7"})
	}
	rec.Close()

	accounts := func(p string) string {
		var out []string
		for _, e := range lines(t, p) {
			out = append(out, e.Account)
		}
		return strings.Join(out, " ")
	}
	for p, want := range map[string]string{path: "a09 a10 a11", path + ".1": "a06 a07 a08", path + ".2": "a03 a04 a05"} {
		if got := accounts(p); got != want {
			t.Errorf("%s: %q, want %q", filepath.Base(p), got, want)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Errorf("more were kept than asked: %v", err)
	}
}
