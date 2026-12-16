// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package fido2

import (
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
