// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

const mdGroup = "274d4c4f-353d-4b7e-8aea-1a11b7697e0a"

func mdStatement(typ, memberID string, statedAt int64) string {
	return fmt.Sprintf(`{"v":1,"type":%q,"group_id":%q,"group_name":"prod-v0.44.0","member_id":%q,"member_name":"paris-54304",`+
		`"remaining":[{"name":"london-54304","endpoint":"10.0.0.1:54304"},{"name":"roubaix-54304","endpoint":"10.0.0.2:54304"}],`+
		`"endpoint":"141.94.219.130:54304","evidence":"par-1 reinstalled with empty disks on 2026-12-05; the vault store is gone","stated_at":%d}`,
		typ, mdGroup, memberID, statedAt)
}

func mdFields(doc string) vaultOpFields {
	sum := sha256.Sum256([]byte(doc))
	return vaultOpFields{
		Operation: "member_destroyed", Handle: "group:" + mdGroup + ":member:unknown",
		Target: hex.EncodeToString(sum[:]), PolicyVersion: 1, Document: &doc,
	}
}

// The runtime's DestroyedBinding (enclave-os-virtual internal/vaultkey
// destroyed.go), written out here so the two are compared, not shared.
func runtimeDestroyedBinding(groupID, memberID, target, approver, nonce string, exp int64) string {
	text := strings.Join([]string{
		"privasys-vault-approval/v2", "0", "member_destroyed",
		"group:" + groupID + ":member:" + memberID, target, "1",
		approver, "-", nonce, strconv.FormatInt(exp, 10),
	}, "\n")
	sum := sha256.Sum256([]byte(text))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestMemberDestroyedBindsAsTheRuntimeRebuildsIt(t *testing.T) {
	doc := mdStatement(memberDestroyedType, "unknown", time.Now().Unix())
	f := mdFields(doc)
	target, err := checkVaultOpFields(f, false)
	if err != nil {
		t.Fatal(err)
	}
	nonce, exp := "AAAAAAAAAAAAAAAAAAAAAA", int64(1796700600)
	fields, _, vaultOp, err := bindVaultOp("user-sub", f, target, nonce, exp)
	if err != nil {
		t.Fatal(err)
	}
	if len(fields.Members) != 0 || fields.Members == nil {
		t.Fatalf("members = %#v, want []", fields.Members)
	}
	if want := runtimeDestroyedBinding(mdGroup, "unknown", target, "oidc:0:user-sub", nonce, exp); vaultOp != want {
		t.Fatalf("vault_op %s, the runtime rebuilds %s", vaultOp, want)
	}
}

// The same vector is in the wallet's test (member-destroyed.test.ts), so the
// three implementations meet on one value.
func TestMemberDestroyedVector(t *testing.T) {
	doc := mdStatement(memberDestroyedType, "unknown", 1796700000)
	sum := sha256.Sum256([]byte(doc))
	target := hex.EncodeToString(sum[:])
	if target != "9c5b6f6991a0ff88dfad8adfca8674683fd11afc0b04f240050f3cdf751a454c" {
		t.Fatalf("statement digest %s", target)
	}
	f := mdFields(doc)
	_, _, vaultOp, err := bindVaultOp("user-sub", f, target, "AAAAAAAAAAAAAAAAAAAAAA", 1796700600)
	if err != nil {
		t.Fatal(err)
	}
	if vaultOp != "fMqEOmP_alFQ7VBPtr9HjJkDJz22_iwaji_tFRc8zso" {
		t.Fatalf("vault_op %s", vaultOp)
	}
}

func TestMemberDestroyedRefusals(t *testing.T) {
	now := time.Now().Unix()
	good := mdStatement(memberDestroyedType, "unknown", now)
	if _, err := checkVaultOpFields(mdFields(good), false); err != nil {
		t.Fatalf("good statement refused: %v", err)
	}
	withdrawn := mdStatement(memberWithdrawnType, "unknown", now)
	if _, err := checkVaultOpFields(mdFields(withdrawn), false); err != nil {
		t.Fatalf("withdrawal refused: %v", err)
	}
	cases := map[string]func(f *vaultOpFields){
		"in a batch":          nil,
		"policy version 0":    func(f *vaultOpFields) { f.PolicyVersion = 0 },
		"issuer 1":            func(f *vaultOpFields) { f.IssuerIndex = 1 },
		"holder":              func(f *vaultOpFields) { f.HolderID, f.HolderHead = strings.Repeat("a", 64), strings.Repeat("b", 64) },
		"members named":       func(f *vaultOpFields) { f.Members = []string{strings.Repeat("c", 64)} },
		"no document":         func(f *vaultOpFields) { f.Document = nil },
		"other target":        func(f *vaultOpFields) { f.Target = strings.Repeat("0", 64) },
		"other group":         func(f *vaultOpFields) { f.Handle = "group:00000000-0000-0000-0000-000000000000:member:unknown" },
		"other member":        func(f *vaultOpFields) { f.Handle = "group:" + mdGroup + ":member:" + strings.Repeat("d", 64) },
		"handle without uuid": func(f *vaultOpFields) { f.Handle = "group:g44:member:unknown" },
	}
	for name, mut := range cases {
		f := mdFields(good)
		inBatch := mut == nil
		if mut != nil {
			mut(&f)
		}
		if _, err := checkVaultOpFields(f, inBatch); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	docs := map[string]string{
		"stated 11 min ago":   mdStatement(memberDestroyedType, "unknown", now-660),
		"stated 11 min ahead": mdStatement(memberDestroyedType, "unknown", now+660),
		"other type":          mdStatement("privasys-member-gone", "unknown", now),
		"extra field":         strings.Replace(good, `"v":1,`, `"v":1,"x":1,`, 1),
		"field twice":         strings.Replace(good, `"v":1,`, `"v":1,"v":1,`, 1),
		"field case":          strings.Replace(good, `"member_name"`, `"Member_Name"`, 1),
		"null remaining":      mdLastStatement(good, `"remaining":null,`),
		"remaining an object": mdLastStatement(good, `"remaining":{},`),
		"remaining is itself": strings.Replace(good, "10.0.0.1:54304", "141.94.219.130:54304", 1),
		"remaining twice":     strings.Replace(good, "10.0.0.2:54304", "10.0.0.1:54304", 1),
		"no port":             strings.Replace(good, "141.94.219.130:54304", "141.94.219.130", 1),
		"empty evidence":      strings.Replace(good, "par-1 reinstalled with empty disks on 2026-12-05; the vault store is gone", "", 1),
		"name with a newline": strings.Replace(good, `"paris-54304"`, `"paris\n54304"`, 1),
		"version 2":           strings.Replace(good, `"v":1`, `"v":2`, 1),
		"trailing data":       good + "{}",
	}
	for name, doc := range docs {
		if _, err := checkVaultOpFields(mdFields(doc), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// mdLastStatement is doc with its remaining list replaced by remaining (the
// whole `"remaining":...,` member).
func mdLastStatement(doc, remaining string) string {
	return strings.Replace(doc, doc[strings.Index(doc, `"remaining"`):strings.Index(doc, `"endpoint":"141`)], remaining, 1)
}

// The group's last member is stated with no members left, so that the group
// is retired in full; the rest of the statement is checked as for any other.
func TestMemberDestroyedLastMember(t *testing.T) {
	now := time.Now().Unix()
	for _, typ := range []string{memberDestroyedType, memberWithdrawnType} {
		last := mdLastStatement(mdStatement(typ, "unknown", now), `"remaining":[],`)
		if _, err := checkVaultOpFields(mdFields(last), false); err != nil {
			t.Fatalf("%s, last member: %v", typ, err)
		}
	}
	last := mdLastStatement(mdStatement(memberDestroyedType, "unknown", now), `"remaining":[],`)
	docs := map[string]string{
		"stated 11 min ago": mdLastStatement(mdStatement(memberDestroyedType, "unknown", now-660), `"remaining":[],`),
		"no port":           strings.Replace(last, "141.94.219.130:54304", "141.94.219.130", 1),
		"empty evidence":    strings.Replace(last, "par-1 reinstalled with empty disks on 2026-12-05; the vault store is gone", "", 1),
		"extra field":       strings.Replace(last, `"v":1,`, `"v":1,"x":1,`, 1),
		"other type":        mdLastStatement(mdStatement("privasys-member-gone", "unknown", now), `"remaining":[],`),
	}
	for name, doc := range docs {
		if _, err := checkVaultOpFields(mdFields(doc), false); err == nil {
			t.Errorf("last member, %s: accepted", name)
		}
	}
	f := mdFields(last)
	f.Target = strings.Repeat("0", 64)
	if _, err := checkVaultOpFields(f, false); err == nil {
		t.Error("last member, other target: accepted")
	}
}
