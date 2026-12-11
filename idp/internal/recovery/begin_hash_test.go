// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
)

// The phrase and the hash every case below shares. The hash is the one the
// wallet computes (bip39.ts phraseHashHex) over the normalised phrase.
const beginPhrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

func beginTest(t *testing.T, refusePlaintext bool) *http.ServeMux {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec("INSERT INTO users (user_id) VALUES ('holder')"); err != nil {
		t.Fatal(err)
	}
	if err := db.StoreRecoveryCodes("holder", []string{HashPhrase(beginPhrase)}); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(db, nil, nil)
	h.SetRefusePlaintextPhrase(refusePlaintext)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /recovery/begin", h.HandleBeginRecovery)
	return mux
}

func beginWith(mux *http.ServeMux, body string) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/recovery/begin", strings.NewReader(body))
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestBeginFindsTheHolderByPhraseHash(t *testing.T) {
	mux := beginTest(t, true)
	code, out := beginWith(mux, `{"phrase_hash":"`+HashPhrase(beginPhrase)+`"}`)
	if code != http.StatusOK || out["user_id"] != "holder" {
		t.Fatalf("begin with the hash: %d %v", code, out)
	}
}

func TestBeginRefusesAWrongOrMalformedHash(t *testing.T) {
	mux := beginTest(t, false)
	wrong := strings.Repeat("0", 64)
	if code, _ := beginWith(mux, `{"phrase_hash":"`+wrong+`"}`); code != http.StatusBadRequest {
		t.Fatalf("a hash no account has: %d, want 400", code)
	}
	for _, bad := range []string{
		strings.ToUpper(HashPhrase(beginPhrase)), // upper case
		HashPhrase(beginPhrase)[:63],             // too short
		beginPhrase,                              // the phrase in the hash field
	} {
		if code, _ := beginWith(mux, `{"phrase_hash":"`+bad+`"}`); code != http.StatusBadRequest {
			t.Fatalf("malformed hash %q: %d, want 400", bad, code)
		}
	}
}

func TestBeginRefusesTheHashAndThePhraseTogether(t *testing.T) {
	mux := beginTest(t, false)
	body := `{"phrase_hash":"` + HashPhrase(beginPhrase) + `","recovery_phrase":"` + beginPhrase + `"}`
	if code, _ := beginWith(mux, body); code != http.StatusBadRequest {
		t.Fatalf("hash and phrase together: %d, want 400", code)
	}
}

func TestPlaintextPhraseOnlyUntilRefused(t *testing.T) {
	for _, field := range []string{"recovery_phrase", "recovery_code"} {
		if code, out := beginWith(beginTest(t, false), `{"`+field+`":"`+beginPhrase+`"}`); code != http.StatusOK || out["user_id"] != "holder" {
			t.Fatalf("%s before the switch: %d %v", field, code, out)
		}
		if code, _ := beginWith(beginTest(t, true), `{"`+field+`":"`+beginPhrase+`"}`); code != http.StatusBadRequest {
			t.Fatalf("%s after the switch: %d, want 400", field, code)
		}
	}
}

func TestBeginLogsNothingFromTheRequest(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	mux := beginTest(t, false)
	beginWith(mux, `{"recovery_phrase":"`+beginPhrase+`"}`)
	beginWith(mux, `{"phrase_hash":"`+HashPhrase(beginPhrase)+`"}`)
	beginWith(mux, `{"phrase_hash":"`+strings.Repeat("0", 64)+`"}`)
	for _, secret := range []string{"abandon", HashPhrase(beginPhrase)} {
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("the log carries %q: %s", secret, buf.String())
		}
	}
}

// TestHashPhraseUntidyVector pins NormalizePhrase against the wallet's
// phraseHashOf (wallet sovereign.test.ts, "normalises a typed phrase exactly
// as the IdP does"): the same untidy input hashes as the tidy phrase.
func TestHashPhraseUntidyVector(t *testing.T) {
	typed := "  Abandon\tABILITY able  about\nabove absent absorb abstract absurd abuse access accident " +
		"account accuse achieve acid acoustic acquire across act action actor actress Actual \n"
	const pinned = "0b07c3c70386fced9d5953dddd210300099eff25a37c98290c5b4f57aab778d8"
	if got := HashPhrase(typed); got != pinned {
		t.Fatalf("HashPhrase of the untidy vector: %s, want %s", got, pinned)
	}
}
