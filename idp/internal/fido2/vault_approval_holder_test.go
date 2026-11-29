// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/idp/internal/vaultbinding"
)

const (
	testHolderID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHolderHead = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testDeviceID   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// A holder approval binds the holder as approver at the head the caller
// read, and nothing of the caller's own identity.
func TestBindVaultV2ForAHolder(t *testing.T) {
	f := vaultV2Fields{
		Operation: "delete", Handle: "vaults/x/k", Members: []string{memberB, memberA},
		HolderID: testHolderID, HolderHead: testHolderHead,
	}
	target, err := checkVaultV2Fields(f, false)
	if err != nil {
		t.Fatal(err)
	}
	fields, _, vaultOp, err := bindVaultV2("owner-sub", f, target, "AAECAwQFBgcICQoLDA0ODw", 1764000600)
	if err != nil {
		t.Fatal(err)
	}
	if fields.Approver != testHolderID || fields.HolderHead != testHolderHead {
		t.Fatalf("fields: %+v", fields)
	}
	want := vaultbinding.BindingV2{Members: f.Members, Op: "delete", Handle: f.Handle, Approver: testHolderID,
		HolderHead: testHolderHead, Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: 1764000600}
	if got, _ := want.VaultOp(); got != vaultOp {
		t.Fatalf("vault_op %s, want %s", vaultOp, got)
	}
}

func TestCheckHolderFields(t *testing.T) {
	if err := checkHolderFields("", ""); err != nil {
		t.Fatalf("no holder: %v", err)
	}
	if err := checkHolderFields(testHolderID, testHolderHead); err != nil {
		t.Fatalf("a holder: %v", err)
	}
	for _, c := range [][2]string{{testHolderID, ""}, {"", testHolderHead}, {strings.ToUpper(testHolderID), testHolderHead}, {"x", testHolderHead}} {
		if checkHolderFields(c[0], c[1]) == nil {
			t.Fatalf("accepted %q / %q", c[0], c[1])
		}
	}
}

func holderComplete(h *Handler, challenge, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.VaultApprovalHolderComplete()(rec, httptest.NewRequest(http.MethodPost,
		"/fido2/vault-approval/holder-complete?challenge="+url.QueryEscape(challenge), strings.NewReader(body)))
	return rec
}

func pendingHolder(h *Handler, op string, exp time.Time) {
	h.challenges.put(op, &challengeEntry{expiresAt: exp, vaultApproval: &vaultApprovalMeta{
		sub: "owner", vaultOp: op, nonce: "n1", exp: exp.Unix(), holderID: testHolderID, holderHead: testHolderHead,
	}})
	h.vaultPending.put(op, &vaultPendingEntry{sub: "owner", expiresAt: exp})
}

// The phone's proof goes to the caller as it is, with the head, nonce and
// expiry the request was opened with.
func TestAHolderProofIsHandedToTheCaller(t *testing.T) {
	h := newDeclineTestHandler()
	exp := time.Now().Add(time.Minute)
	pendingHolder(h, "op1", exp)

	stmt := "privasys-holder-statement/v1\n" + testHolderID + "\n1"
	body := `{"device_id":"` + testDeviceID + `","signature":"MEUCIQ","statements":[{"text":` + strconvQuote(stmt) + `,"signature":"c2ln"}]}`
	if rec := holderComplete(h, "op1", body); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	res, ok := h.vaultResults.take("op1", "owner")
	if !ok || res.proof == nil {
		t.Fatal("no proof stashed for the owner")
	}
	var p holderProof
	if err := json.Unmarshal(res.proof, &p); err != nil {
		t.Fatal(err)
	}
	if p.DeviceID != testDeviceID || p.HolderHead != testHolderHead || p.Nonce != "n1" || p.Exp != exp.Unix() ||
		p.Signature != "MEUCIQ" || len(p.Statements) != 1 || p.Statements[0].Text != stmt || p.Statements[0].Signature != "c2ln" {
		t.Fatalf("proof: %+v", p)
	}
	// Answered once.
	if rec := holderComplete(h, "op1", body); rec.Code != http.StatusNotFound {
		t.Fatalf("second answer: %d", rec.Code)
	}
}

func TestAHolderApprovalTakesNoPasskeyAndAnIssuerOneNoProof(t *testing.T) {
	h := newDeclineTestHandler()
	exp := time.Now().Add(time.Minute)
	pendingHolder(h, "holder-op", exp)
	// The passkey completion leaves a holder approval alone.
	rec := httptest.NewRecorder()
	h.VaultApprovalComplete(nil, "privasys-platform")(rec, httptest.NewRequest(http.MethodPost,
		"/fido2/vault-approval/complete?challenge=holder-op", strings.NewReader("{}")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("passkey answer to a holder approval: %d", rec.Code)
	}
	if _, ok := h.challenges.pop("holder-op"); !ok {
		t.Fatal("the passkey attempt consumed the holder approval")
	}

	// An issuer approval takes no holder proof.
	h.challenges.put("issuer-op", &challengeEntry{expiresAt: exp, vaultApproval: &vaultApprovalMeta{sub: "owner", vaultOp: "issuer-op", exp: exp.Unix()}})
	body := `{"device_id":"` + testDeviceID + `","signature":"MEUCIQ"}`
	if rec := holderComplete(h, "issuer-op", body); rec.Code != http.StatusNotFound {
		t.Fatalf("holder proof for an issuer approval: %d", rec.Code)
	}
}

func TestAHolderProofIsRefusedWhenMalformed(t *testing.T) {
	h := newDeclineTestHandler()
	exp := time.Now().Add(time.Minute)
	pendingHolder(h, "op", exp)
	long := strings.Repeat("A", 200)
	for name, body := range map[string]string{
		"not JSON":           `nope`,
		"device id":          `{"device_id":"xyz","signature":"MEUCIQ"}`,
		"no signature":       `{"device_id":"` + testDeviceID + `","signature":""}`,
		"long signature":     `{"device_id":"` + testDeviceID + `","signature":"` + long + `"}`,
		"foreign statement":  `{"device_id":"` + testDeviceID + `","signature":"MEUCIQ","statements":[{"text":"privasys-vault-approval/v2\nx","signature":"c2ln"}]}`,
		"unsigned statement": `{"device_id":"` + testDeviceID + `","signature":"MEUCIQ","statements":[{"text":"privasys-holder-statement/v1\nx"}]}`,
	} {
		if rec := holderComplete(h, "op", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, rec.Code)
		}
	}
	// None of them spent the request.
	if _, ok := h.challenges.pop("op"); !ok {
		t.Fatal("a refused answer spent the request")
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
