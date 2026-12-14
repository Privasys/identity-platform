// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// The av_genesis vector shared with the attribute verifier
// (container-app-attribute-verifier a1f391e, internal/vaultbind/genesis_test.go)
// and the wallet: a genesis statement, its target, the binding text and the
// vault_op.
const (
	avgAppID  = "304e0fe6-2f80-473a-a8c7-68916de8db65"
	avgTarget = "7655a2f32c59fa4cec264f36e481695eaf2d883dcc7a139e47d28daf9d4070b3"
)

// avgStatement is the shared vector's statement as the verifier writes it,
// already in JCS form.
func avgStatement() string {
	r := func(s string) string { return strings.Repeat(s, 32) }
	return `{"app_id":"` + avgAppID + `","constellation_id":"c-test","exp":1797300600,` +
		`"handles":["apps.privasys.org/304e0fe62f80473aa8c768916de8db65/anchors/issuance-0011223344556677",` +
		`"apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive"],"image_digest":"` + r("5a") + `",` +
		`"members":[{"endpoint":"198.51.100.1:54330","member_id":"` + r("11") + `"},` +
		`{"endpoint":"198.51.100.2:54330","member_id":"` + r("22") + `"},` +
		`{"endpoint":"198.51.100.3:54330","member_id":"` + r("33") + `"}],` +
		`"mrenclave":"` + r("6b") + `","n":3,"nonce":"c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0"}`
}

func TestAvGenesisBindingVector(t *testing.T) {
	r := func(s string) string { return strings.Repeat(s, 32) }
	const appID = avgAppID
	stmt := avgStatement()
	jcs, err := vaultbinding.CanonicalJSON([]byte(stmt))
	if err != nil || string(jcs) != stmt {
		t.Fatalf("the statement is not in JCS form: %v", err)
	}
	sum := sha256.Sum256(append([]byte("privasys-av-genesis/v1\n"), jcs...))
	const target = avgTarget
	if got := hex.EncodeToString(sum[:]); got != target {
		t.Fatalf("target %s", got)
	}
	b := vaultbinding.BindingV2{
		Members: []string{r("33"), r("11"), r("22")},
		Op:      vaultbinding.BindAvGenesis, Handle: appID, Target: target,
		Approver: vaultbinding.OidcApprover(0, "owner-sub-example"),
		Nonce:    "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300300,
	}
	want := "privasys-vault-approval/v2\n3\n" + r("11") + "\n" + r("22") + "\n" + r("33") +
		"\nav_genesis\n" + appID + "\n" + target + "\n0\noidc:0:owner-sub-example\n-\nAAECAwQFBgcICQoLDA0ODw\n1797300300"
	txt, err := b.Text()
	if err != nil || txt != want {
		t.Fatalf("text %q %v", txt, err)
	}
	op, err := b.VaultOp()
	if err != nil || op != "JV3fqds8xWNTOWqBkzpImMSzhsRw7aAMu61dQhZrI7o" {
		t.Fatalf("vault_op %s %v", op, err)
	}
}

// An av_genesis names its vaults, binds a 64-hex statement digest at policy
// version 0, is the owner's passkey approval, and is one approval each.
func TestAvGenesisFields(t *testing.T) {
	// The binding's members are the statement's, in any order.
	m := []string{strings.Repeat("33", 32), strings.Repeat("11", 32), strings.Repeat("22", 32)}
	ok := vaultV2Fields{Operation: "av_genesis", Handle: avgAppID, Target: avgTarget, Members: m,
		Genesis: json.RawMessage(avgStatement())}
	if _, err := checkVaultV2Fields(ok, false); err != nil {
		t.Fatalf("an av_genesis: %v", err)
	}
	// The same statement with whitespace and its keys in another order has
	// the same JCS form, so the same target.
	spaced := ok
	spaced.Genesis = json.RawMessage(" {\n \"n\": 3," + strings.TrimPrefix(avgStatement(), "{") + " ")
	spaced.Genesis = json.RawMessage(strings.Replace(string(spaced.Genesis), `"mrenclave":"`+strings.Repeat("6b", 32)+`","n":3,`, `"mrenclave":"`+strings.Repeat("6b", 32)+`",`, 1))
	if _, err := checkVaultV2Fields(spaced, false); err != nil {
		t.Fatalf("a spaced, reordered statement: %v", err)
	}
	if _, err := checkVaultV2Fields(ok, true); err == nil {
		t.Error("in a batch: accepted")
	}
	bad := map[string]func(*vaultV2Fields){
		"no members":     func(f *vaultV2Fields) { f.Members = nil },
		"no target":      func(f *vaultV2Fields) { f.Target = "" },
		"short target":   func(f *vaultV2Fields) { f.Target = strings.Repeat("ab", 31) },
		"upper target":   func(f *vaultV2Fields) { f.Target = strings.ToUpper(avgTarget) },
		"another target": func(f *vaultV2Fields) { f.Target = strings.Repeat("ab", 32) },
		"policy version": func(f *vaultV2Fields) { f.PolicyVersion = 1 },
		"a holder":       func(f *vaultV2Fields) { f.HolderID = "h"; f.HolderHead = strings.Repeat("ab", 32) },
		"no genesis":     func(f *vaultV2Fields) { f.Genesis = nil },
		"a null genesis": func(f *vaultV2Fields) { f.Genesis = json.RawMessage("null") },
		"an array":       func(f *vaultV2Fields) { f.Genesis = json.RawMessage(`[1]`) },
		"another app":    func(f *vaultV2Fields) { f.Handle = "00000000-2f80-473a-a8c7-68916de8db65" },
		"a changed member": func(f *vaultV2Fields) {
			f.Genesis = json.RawMessage(strings.Replace(avgStatement(), "198.51.100.1", "198.51.100.9", 1))
		},
		"a member fewer": func(f *vaultV2Fields) { f.Members = m[:2] },
		"a member more":  func(f *vaultV2Fields) { f.Members = append(append([]string{}, m...), strings.Repeat("44", 32)) },
		"another member": func(f *vaultV2Fields) { f.Members = []string{m[0], m[1], strings.Repeat("44", 32)} },
		"a member twice in genesis": func(f *vaultV2Fields) {
			f.Genesis = json.RawMessage(strings.Replace(avgStatement(), `"member_id":"`+strings.Repeat("22", 32), `"member_id":"`+strings.Repeat("11", 32), 1))
		},
		"too long": func(f *vaultV2Fields) {
			f.Genesis = json.RawMessage(strings.TrimSuffix(avgStatement(), "}") + `,"pad":"` + strings.Repeat("x", 16<<10) + `"}`)
		},
	}
	for name, change := range bad {
		f := ok
		change(&f)
		if _, err := checkVaultV2Fields(f, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// genesis belongs to av_genesis alone.
func TestGenesisOnOtherOpsIsRefused(t *testing.T) {
	m := []string{strings.Repeat("11", 32)}
	f := vaultV2Fields{Operation: "retire_tee", Handle: "k1", Target: strings.Repeat("ab", 32), PolicyVersion: 3, Members: m,
		Genesis: json.RawMessage(avgStatement())}
	if _, err := checkVaultV2Fields(f, false); err == nil {
		t.Fatal("genesis on retire_tee: accepted")
	}
	f.Genesis = json.RawMessage("null")
	if _, err := checkVaultV2Fields(f, false); err != nil {
		t.Fatalf("a null genesis on retire_tee: %v", err)
	}
}

// The wallet's summary carries the statement as the caller sent it.
func TestGenesisReachesTheWalletSummary(t *testing.T) {
	out, err := json.Marshal(vaultApprovalSummary{Operation: "av_genesis"}.withGenesis(json.RawMessage(avgStatement())))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Genesis json.RawMessage `json:"genesis"`
	}
	if err := json.Unmarshal(out, &got); err != nil || string(got.Genesis) != avgStatement() {
		t.Fatalf("genesis in the summary: %s %v", got.Genesis, err)
	}
	out, _ = json.Marshal(vaultApprovalSummary{Operation: "promote"}.withGenesis(nil))
	if strings.Contains(string(out), "genesis") {
		t.Fatalf("a summary without genesis: %s", out)
	}
}

// An approval may not outlive the genesis it approves (the shared vector's
// statement expires at 1797300600).
func TestAvGenesisLifetime(t *testing.T) {
	g := json.RawMessage(avgStatement())
	for exp, ok := range map[int64]bool{1797300000: true, 1797300600: true, 1797300601: false} {
		if err := checkAvGenesisLifetime(g, exp); (err == nil) != ok {
			t.Errorf("approval exp %d: %v", exp, err)
		}
	}
	if err := checkAvGenesisLifetime(json.RawMessage(`{"app_id":"x"}`), 1); err == nil {
		t.Error("a genesis without exp: accepted")
	}
}
