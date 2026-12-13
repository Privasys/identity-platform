// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

// What the wallet shows for a device sign-in (RFC 8628), and the digest its
// passkey challenge commits to, so the card cannot show something other than
// what privasys.id holds for the request. A device sign-in grants a token for
// a platform to whoever started it, so the person must see the code their
// terminal printed, the platform, where the request came from, and what it
// grants (RFC 8628 section 5.4).

// DeviceAccessPlatformAccount is the fixed id of what a device sign-in
// grants. The wallet maps it to its localised sentence.
const DeviceAccessPlatformAccount = "platform-account-api"

// deviceDigestLabel names the digest's version.
const deviceDigestLabel = "privasys-device-signin/v1"

// DeviceDisplay is the request as the wallet shows it.
type DeviceDisplay struct {
	ClientName string
	UserCode   string // the display form the terminal printed
	Platform   string // the audience the token is for
	StartedIP  string // the address /device_authorization was called from
	Access     string
}

var errNewline = errors.New("a device sign-in field holds a line break")

func (d DeviceDisplay) check() error {
	for _, f := range []string{d.ClientName, d.UserCode, d.Platform, d.StartedIP, d.Access} {
		if strings.ContainsAny(f, "\r\n") {
			return errNewline
		}
	}
	return nil
}

// Digest is base64url(SHA-256(UTF-8 of label "\n" client_name "\n"
// user_code "\n" platform "\n" started_ip "\n" access)): the binding
// challenge the wallet's passkey ceremony must use for this request.
func (d DeviceDisplay) Digest() string {
	s := deviceDigestLabel + "\n" + d.ClientName + "\n" + d.UserCode + "\n" + d.Platform + "\n" + d.StartedIP + "\n" + d.Access
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// DeviceDigestOf returns the binding challenge a device sign-in's passkey
// ceremony must use, and whether sessionID is a device sign-in at all.
func (ss *SessionStore) DeviceDigestOf(sessionID string) (digest string, device bool) {
	s, ok := ss.Get(sessionID)
	if !ok || !s.Facts.Device || s.Facts.DeviceDisplay == nil {
		return "", false
	}
	return s.Facts.DeviceDisplay.Digest(), true
}

// deviceApproveMaxAge is the oldest access token POST /device/approve takes:
// the verification page's sign-in, made for this approval.
const deviceApproveMaxAge = 2 * time.Minute

// deviceNow is the clock /device/approve reads (a test moves it).
var deviceNow = time.Now

// deviceClients are the clients that may start a device sign-in (RFC 8628).
var deviceClients = map[string]bool{"privasys-cli": true}

// SetDeviceClients names the clients that may use the device grant
// (IDP_DEVICE_CLIENTS, comma-separated; default privasys-cli). Called once at
// start, before the server answers.
func SetDeviceClients(ids string) {
	m := map[string]bool{}
	for _, id := range strings.Split(ids, ",") {
		if id = strings.TrimSpace(id); id != "" {
			m[id] = true
		}
	}
	deviceClients = m
}
