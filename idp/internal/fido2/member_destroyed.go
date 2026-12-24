// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package fido2

// A destroyed member's statement (op member_destroyed, the approval binding with no
// vaults named). A key's owner states that one member of a vault group was
// destroyed with its host, or withdraws that statement. The runtime and the
// CLI check it, never a vault (enclave-os-virtual internal/vaultkey
// destroyed.go). privasys.id checks the statement is in the exact form the
// runtime accepts, so a draft the runtime would refuse never reaches the
// owner's phone, and the wallet shows it from these bytes.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	memberDestroyedType   = "privasys-member-destroyed"
	memberWithdrawnType   = "privasys-member-destroyed-withdrawn"
	memberIDUnknown       = "unknown"
	memberDestroyedMaxDoc = 16 << 10
	// memberStatedAtWindow is how far stated_at may be from the token's iat,
	// which is the begin time (the runtime's rule).
	memberStatedAtWindow = int64(600)
	memberMaxRemaining   = 16
	memberMaxNameBytes   = 128
	memberMaxEvidence    = 2000
)

// memberDestroyedHandle is group:<group id, a UUID>:member:<member id, 64 hex,
// or "unknown" where it was never recorded>.
var memberDestroyedHandle = regexp.MustCompile(`^group:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):member:([0-9a-f]{64}|unknown)$`)

// memberStatementFields is the statement's exact field set.
var memberStatementFields = []string{
	"v", "type", "group_id", "group_name", "member_id", "member_name",
	"remaining", "endpoint", "evidence", "stated_at",
}

type memberRemaining struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

type memberStatement struct {
	V          int               `json:"v"`
	Type       string            `json:"type"`
	GroupID    string            `json:"group_id"`
	GroupName  string            `json:"group_name"`
	MemberID   string            `json:"member_id"`
	MemberName string            `json:"member_name"`
	Remaining  []memberRemaining `json:"remaining"`
	Endpoint   string            `json:"endpoint"`
	Evidence   string            `json:"evidence"`
	StatedAt   int64             `json:"stated_at"`
}

// checkMemberDestroyedStatement checks a statement carried for the wallet is
// the one the binding names, in the form the runtime accepts: its bytes hash
// to the target; it names the handle's group and member; it has exactly the
// statement's fields, each present and well formed; and it was stated within
// the runtime's window of now.
func checkMemberDestroyedStatement(doc, groupID, memberID, target string, now int64) error {
	if doc == "" || len(doc) > memberDestroyedMaxDoc {
		return errors.New("document must be the statement, at most 16 KiB")
	}
	if !utf8.ValidString(doc) {
		return errors.New("statement is not UTF-8")
	}
	sum := sha256.Sum256([]byte(doc))
	if hex.EncodeToString(sum[:]) != target {
		return errors.New("target is not the SHA-256 of document")
	}
	// Exactly these keys, each once and spelled exactly: Go matches field
	// names without regard to case, and the wallet reads the exact keys.
	keys, err := topLevelKeys([]byte(doc))
	if err != nil {
		return err
	}
	if len(keys) != len(memberStatementFields) {
		return errors.New("statement must have exactly its fields")
	}
	for _, k := range memberStatementFields {
		if !keys[k] {
			return errors.New("statement must have exactly its fields")
		}
	}
	var s memberStatement
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return errors.New("statement is not in its form")
	}
	if dec.More() {
		return errors.New("statement has trailing data")
	}
	if s.V != 1 {
		return errors.New("statement version must be 1")
	}
	if s.Type != memberDestroyedType && s.Type != memberWithdrawnType {
		return errors.New("statement type is not a destroyed member's or its withdrawal")
	}
	if s.GroupID != groupID || s.MemberID != memberID {
		return errors.New("statement does not name the handle's group and member")
	}
	if !displayLine(s.GroupName) || !displayLine(s.MemberName) {
		return errors.New("group_name and member_name must be one line of text")
	}
	ep, err := normEndpoint(s.Endpoint)
	if err != nil {
		return err
	}
	if s.Evidence == "" || len(s.Evidence) > memberMaxEvidence || hasControl(s.Evidence, true) {
		return errors.New("evidence must be text, at most 2000 bytes")
	}
	// The members left, as a list: empty when this was the group's last
	// member, so that the group is retired in full. null is not a list.
	if s.Remaining == nil || len(s.Remaining) > memberMaxRemaining {
		return errors.New("remaining must list the members left")
	}
	seen := map[string]bool{ep: true}
	names := map[string]bool{s.MemberName: true}
	for _, r := range s.Remaining {
		if !displayLine(r.Name) {
			return errors.New("each remaining member needs a name")
		}
		rep, err := normEndpoint(r.Endpoint)
		if err != nil {
			return err
		}
		if seen[rep] || names[r.Name] {
			return errors.New("remaining names each other member once, never this one")
		}
		seen[rep], names[r.Name] = true, true
	}
	if s.StatedAt <= 0 || s.StatedAt < now-memberStatedAtWindow || s.StatedAt > now+memberStatedAtWindow {
		return errors.New("stated_at must be within 10 minutes of now")
	}
	return nil
}

// topLevelKeys reads an object's keys, refusing a key given twice.
func topLevelKeys(doc []byte) (map[string]bool, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("statement is not a JSON object")
	}
	keys := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, errors.New("statement is not JSON")
		}
		k, _ := t.(string)
		if keys[k] {
			return nil, errors.New("statement names a field twice")
		}
		keys[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, errors.New("statement is not JSON")
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, errors.New("statement is not JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("statement has trailing data")
	}
	return keys, nil
}

// normEndpoint checks host:port and returns it lower-cased.
func normEndpoint(ep string) (string, error) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil || host == "" || hasControl(host, false) || strings.ContainsAny(host, " /") {
		return "", errors.New("endpoint must be host:port")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return "", errors.New("endpoint must be host:port")
	}
	return strings.ToLower(net.JoinHostPort(host, port)), nil
}

// displayLine is a non-empty name of one line, with no control characters.
func displayLine(s string) bool {
	return s != "" && len(s) <= memberMaxNameBytes && !hasControl(s, false)
}

// hasControl reports control or bidirectional-format characters; newlines are
// allowed only when multiline.
func hasControl(s string, multiline bool) bool {
	for _, r := range s {
		if multiline && r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}
