// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Privasys/idp/internal/vaultbinding"
)

// An approval's context is the initiator's, never bound: the wallet shows as
// fact only what the binding carries. Two rules keep it from speaking for
// another app.
//
// context.app_id is what the wallet fetches release provenance with. When the
// handle names an app, an app_id that names another one is refused: the card
// would show that app's release beside this app's key.
//
// context.app_name is never the subject of an approval. The app is the one its
// handle names; a name the initiator typed could be any app's. It is dropped
// from what the wallet and the push are given.

var errContextAppID = errors.New("context.app_id is not the app the handle names")

// handleAppID is the app a handle names, or "" when it names none: an app's
// key (apps.privasys.org/<app id>/<key>), its policy (app:<app id>:policy), or
// an av_genesis, whose handle is the app id.
func handleAppID(operation, handle string) string {
	if a := handleApp(handle); a != "" {
		return a
	}
	if m := appPolicyHandle.FindStringSubmatch(handle); m != nil {
		return m[1]
	}
	if operation == string(vaultbinding.BindAvGenesis) {
		return handle
	}
	return ""
}

// sameAppID compares two spellings of one app id: 32 hex digits, with or
// without the dashes of the UUID form, in either case.
func sameAppID(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "-", "")) }
	return norm(a) == norm(b)
}

// checkContextAppID refuses a context.app_id that names another app than the
// handle. An app_id beside a handle that names no app is left as it is.
func checkContextAppID(operation, handle, appID string) error {
	if appID == "" {
		return nil
	}
	if h := handleAppID(operation, handle); h != "" && !sameAppID(h, appID) {
		return errContextAppID
	}
	return nil
}

// profileContextMaxBytes bounds each of a promote's profile fields: a profile
// is under 1 KiB, and current_profiles a handful of them.
const profileContextMaxBytes = 64 << 10

// profileContext passes on a promote's network-confinement display context,
// each field JSON-encoded text: target_profile, the new version's profile (a
// JSON object), and current_profiles, the profiles in force (a JSON array).
// Neither is bound: the wallet recomputes profile_binding_digest from
// target_profile and refuses a mismatch with the bound target, and
// current_profiles only ever adds a warning. The text is passed on unchanged,
// or dropped: on another operation, over the bound, or not of its shape.
func profileContext(operation, target, current string) (string, string) {
	if operation != "" && operation != string(vaultbinding.BindPromote) {
		return "", ""
	}
	return jsonTextOfKind(target, '{'), jsonTextOfKind(current, '[')
}

// currentDocumentContext passes on an app_policy's policy in force, the JSON
// text of the document the control plane holds for the app, for the wallet to
// show what the new document removes and adds. Bound by nothing: the wallet
// reads it only to add lines, never to say less, and always shows the vault
// builds from the bound document itself. Dropped on another operation, over
// the bound, or not a JSON object.
func currentDocumentContext(operation, current string) string {
	if operation != string(vaultbinding.BindAppPolicy) {
		return ""
	}
	return jsonTextOfKind(current, '{')
}

// jsonTextOfKind is v when it is valid JSON of at most profileContextMaxBytes
// whose value opens with open ('{' an object, '[' an array), else "".
func jsonTextOfKind(v string, open byte) string {
	t := bytes.TrimSpace([]byte(v))
	if len(v) > profileContextMaxBytes || len(t) == 0 || t[0] != open || !json.Valid(t) {
		return ""
	}
	return v
}
