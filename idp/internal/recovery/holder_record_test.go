// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package recovery

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/store"
)

const testHolder = "980c3f63538c5e37a6772d04ea2bba96ffc816bf5db88ac38dc9fba2c082bb0a"

func holderMux(t *testing.T) *http.ServeMux {
	t.Helper()
	h, _, mux := identityTestHandler(t)
	mux.HandleFunc("PUT /recovery/holder-record", h.HandlePutHolderRecord)
	mux.HandleFunc("GET /recovery/holder-record", h.HandleGetHolderRecord)
	return mux
}

func statement(holder string, seq int) store.HolderStatement {
	return store.HolderStatement{
		Text:      fmt.Sprintf("privasys-holder-statement/v1\n%s\n%d\n-\ngenesis", holder, seq),
		Signature: "MEUCIQCUCqybzMU_laM-lzwSckc6iTNUeACBoN-YwlxOVGiyKgIgeAk80LNT4RWb6DJ6ep",
	}
}

func putBody(t *testing.T, holder string, s ...store.HolderStatement) string {
	t.Helper()
	b, err := json.Marshal(holderRecordBody{HolderID: holder, Statements: s})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func getRecord(t *testing.T, mux *http.ServeMux, bearer string) (int, holderRecordBody) {
	t.Helper()
	rec := call(mux, "GET", "/recovery/holder-record?holder_id="+testHolder, "", bearer)
	var out holderRecordBody
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, out
}

func TestAHolderRecordIsKeptInOrderWithoutRepeats(t *testing.T) {
	mux := holderMux(t)
	if code, _ := getRecord(t, mux, "wallet:alice-drive"); code != http.StatusNotFound {
		t.Fatalf("empty: %d", code)
	}
	a, b, c := statement(testHolder, 0), statement(testHolder, 1), statement(testHolder, 2)
	if rec := call(mux, "PUT", "/recovery/holder-record", putBody(t, testHolder, a, b), "wallet:alice-drive"); rec.Code != http.StatusOK {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	// Another phone sends what it holds: only what is new is added, after the rest.
	if rec := call(mux, "PUT", "/recovery/holder-record", putBody(t, testHolder, b, c, a), "wallet:alice-drive"); rec.Code != http.StatusOK {
		t.Fatalf("second put: %d %s", rec.Code, rec.Body.String())
	}
	code, got := getRecord(t, mux, "wallet:alice-drive")
	if code != http.StatusOK || len(got.Statements) != 3 || got.Statements[0] != a || got.Statements[1] != b || got.Statements[2] != c {
		t.Fatalf("record: %d %+v", code, got)
	}
}

func TestAHolderRecordIsTheAccountsOwn(t *testing.T) {
	mux := holderMux(t)
	if rec := call(mux, "PUT", "/recovery/holder-record", putBody(t, testHolder, statement(testHolder, 0)), "wallet:alice-drive"); rec.Code != http.StatusOK {
		t.Fatalf("put: %d", rec.Code)
	}
	// Another account neither reads it nor adds to it.
	if code, _ := getRecord(t, mux, "wallet:bob"); code != http.StatusNotFound {
		t.Fatalf("other account reads: %d", code)
	}
	if rec := call(mux, "PUT", "/recovery/holder-record", putBody(t, testHolder, statement(testHolder, 5)), "wallet:bob"); rec.Code != http.StatusOK {
		t.Fatalf("other account put: %d", rec.Code)
	}
	if _, got := getRecord(t, mux, "wallet:alice-drive"); len(got.Statements) != 1 {
		t.Fatalf("alice's record changed: %+v", got)
	}
	// No bearer, no record.
	if rec := call(mux, "GET", "/recovery/holder-record?holder_id="+testHolder, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no bearer: %d", rec.Code)
	}
}

func TestAHolderRecordTakesOnlyThisHoldersStatements(t *testing.T) {
	mux := holderMux(t)
	other := strings.Repeat("ab", 32)
	tooLong := statement(testHolder, 0)
	tooLong.Text += strings.Repeat("x", maxHolderStatementBytes)
	badSig := statement(testHolder, 0)
	badSig.Signature = "not base64url!"
	many := make([]store.HolderStatement, maxHolderStatementsPerPut+1)
	for i := range many {
		many[i] = statement(testHolder, i)
	}
	for name, body := range map[string]string{
		"another holder's statement": putBody(t, testHolder, statement(other, 0)),
		"not a statement":            putBody(t, testHolder, store.HolderStatement{Text: "hello", Signature: "AAAA"}),
		"a text over 64 KiB":         putBody(t, testHolder, tooLong),
		"a signature not base64url":  putBody(t, testHolder, badSig),
		"no statements":              putBody(t, testHolder),
		"too many at once":           putBody(t, testHolder, many...),
		"a holder_id not hex":        putBody(t, "XYZ", statement("XYZ", 0)),
	} {
		if rec := call(mux, "PUT", "/recovery/holder-record", body, "wallet:alice-drive"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if code, _ := getRecord(t, mux, "wallet:alice-drive"); code != http.StatusNotFound {
		t.Fatalf("something was kept: %d", code)
	}
}

func TestAHolderRecordHasABound(t *testing.T) {
	mux := holderMux(t)
	for start := 0; start < store.MaxHolderStatements; start += maxHolderStatementsPerPut {
		batch := make([]store.HolderStatement, 0, maxHolderStatementsPerPut)
		for i := start; i < start+maxHolderStatementsPerPut && i < store.MaxHolderStatements; i++ {
			batch = append(batch, statement(testHolder, i))
		}
		if rec := call(mux, "PUT", "/recovery/holder-record", putBody(t, testHolder, batch...), "wallet:alice-drive"); rec.Code != http.StatusOK {
			t.Fatalf("fill at %d: %d", start, rec.Code)
		}
	}
	rec := call(mux, "PUT", "/recovery/holder-record", putBody(t, testHolder, statement(testHolder, store.MaxHolderStatements)), "wallet:alice-drive")
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over the bound: %d", rec.Code)
	}
}
