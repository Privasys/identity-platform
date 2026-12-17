// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		// Allow connections from privasys.org subdomains and localhost
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true // Mobile clients may not send Origin
		}
		return allowedOrigin(origin)
	},
}

var originPattern = regexp.MustCompile(`^https?://(localhost(:\d+)?|(.+\.)?privasys\.(org|id))$`)

func allowedOrigin(origin string) bool {
	return originPattern.MatchString(origin)
}

// sessionIDPattern validates session IDs are safe alphanumeric + hyphens.
var sessionIDPattern = regexp.MustCompile(`^[a-zA-Z0-9\-]{8,128}$`)

// HandleWebSocket upgrades an HTTP connection to WebSocket and joins the relay.
//
// Query parameters:
//   - session: the session ID (required, 8-128 chars, alphanumeric + hyphens)
//   - role: "browser" or "wallet" (required)
func HandleWebSocket(hub *Hub, w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session")
	role := r.URL.Query().Get("role")

	if sessionID == "" || role == "" {
		http.Error(w, `{"error":"session and role query params required"}`, http.StatusBadRequest)
		return
	}

	if !sessionIDPattern.MatchString(sessionID) {
		http.Error(w, `{"error":"invalid session ID format"}`, http.StatusBadRequest)
		return
	}

	if role != RoleBrowser && role != RoleWallet {
		http.Error(w, `{"error":"role must be 'browser' or 'wallet'"}`, http.StatusBadRequest)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("websocket upgrade failed: %v", err)
		return
	}

	hub.Join(sessionID, role, conn)
}

// notifyRequest is the JSON body for POST /notify.
type notifyRequest struct {
	PushToken string `json:"pushToken"`
	SessionID string `json:"sessionId"`
	RpID      string `json:"rpId"`
	AppName   string `json:"appName,omitempty"`
	Origin    string `json:"origin"`
	BrokerURL string `json:"brokerUrl"`
	Type      string `json:"type,omitempty"` // "auth-request"

	// Session-relay fields. Only set when the SDK opted into the
	// sealed-CBOR bootstrap. They MUST be forwarded to the wallet
	// in the push payload, otherwise the wallet falls back to a
	// vanilla passkey against `rpId` (typically the IdP, which has
	// no enclave measurements) and stores a bogus `teeType:'none'`
	// trust row.
	Mode    string `json:"mode,omitempty"`    // "session-relay" | "voucher-only"
	SdkPub  string `json:"sdkPub,omitempty"`  // SEC1 P-256 base64url
	AppHost string `json:"appHost,omitempty"` // attestation target host
	Nonce   string `json:"nonce,omitempty"`   // replay window nonce
	// Sid: the IdP session id (from the browser's JWT) the voucher must
	// be written to, so the wallet targets the SAME row the browser polls.
	// Only sent on the voucher-only path.
	Sid string `json:"sid,omitempty"`
	// ExtraAppHosts: additional enclave hosts to voucher in the same
	// ceremony (multi-app attestation). The SDK has always sent this on
	// the push path; the broker previously dropped it, silently degrading
	// returning-user PUSH sign-ins to a single-host voucher (QR scans
	// were unaffected).
	ExtraAppHosts []string `json:"extraAppHosts,omitempty"`
	// ClientID: the OIDC client the session belongs to. The wallet needs
	// it on the voucher-only path to locate/create the session row via
	// POST /sessions/encauth {client_id, device_id}.
	ClientID string `json:"clientId,omitempty"`
	// DescriptorHash: 16-byte SHA-256 prefix (base64url) of the relay
	// descriptor the SDK published for this session. Expo push data is
	// size-capped, so attribute requirements and paid-disclosure vouchers
	// ride the descriptor; the wallet GETs /connect/<sessionId> and
	// verifies it against this pin — same trust model as a QR scan.
	DescriptorHash string `json:"descriptorHash,omitempty"`
	// ExpiresIn: how many seconds from now the caller keeps waiting for the
	// answer (1 to maxNotifyExpiresIn). The broker turns it into the push's
	// expiresAt on its own clock, so a browser's wrong clock cannot move it,
	// and gives it to the push service as the message's ttl.
	ExpiresIn *int64 `json:"expiresIn,omitempty"`
	// Site: on the voucher-only path, the page that asks (an https origin),
	// as the sign-in frame pinned it, for the card's "Asked from". Display
	// only.
	Site string `json:"site,omitempty"`
	// Spend: on the voucher-only path, the app also asks to spend the
	// holder's credits: {"cap": <whole credits>} or {} for the wallet's own
	// suggestion. The wallet shows the consent for appHost only.
	Spend *notifySpend `json:"spend,omitempty"`
}

// notifySpend is the spending consent a voucher-only request asks for.
type notifySpend struct {
	Cap *int64 `json:"cap,omitempty"`
}

// maxSpendCap bounds a cap in whole credits (1 credit = £0.000001): £1,000,000.
const maxSpendCap = 1_000_000_000_000

// siteOrigin is an https origin and nothing more (no path, query or
// credentials), at most 200 characters; "" when it is not one.
func siteOrigin(s string) string {
	if s == "" || len(s) > 200 {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return "https://" + strings.ToLower(u.Host)
}

// maxNotifyExpiresIn is the longest wait a push may announce: 15 minutes, the
// most the wallet keeps a request open.
const maxNotifyExpiresIn = 15 * 60

// callerAddress is the address the proxy in front of the relay saw, for the
// wallet to show: the last hop of X-Forwarded-For. What stands before it is
// whatever the caller sent. "" when it is no address.
func callerAddress(r *http.Request) string {
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	addr := strings.TrimSpace(hops[len(hops)-1])
	if addr == "" {
		addr = r.RemoteAddr
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return ""
}

// HandleNotify sends a push notification to the wallet via Expo push service.
func HandleNotify(w http.ResponseWriter, r *http.Request, expoPushURL, expoAccessToken string) {
	origin := r.Header.Get("Origin")
	if origin != "" && allowedOrigin(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	}

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		http.Error(w, `{"error":"bad request body"}`, http.StatusBadRequest)
		return
	}

	var req notifyRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
		return
	}

	if req.PushToken == "" || req.SessionID == "" || req.RpID == "" {
		http.Error(w, `{"error":"pushToken, sessionId, and rpId are required"}`, http.StatusBadRequest)
		return
	}
	if req.Site != "" && siteOrigin(req.Site) == "" {
		http.Error(w, `{"error":"site must be an https origin"}`, http.StatusBadRequest)
		return
	}
	if req.Spend != nil && (req.Mode != "voucher-only" || (req.Spend.Cap != nil && (*req.Spend.Cap < 1 || *req.Spend.Cap > maxSpendCap))) {
		http.Error(w, `{"error":"spend is a voucher-only request's, with a cap of 1 to 10^12 credits"}`, http.StatusBadRequest)
		return
	}
	if req.ExpiresIn != nil && (*req.ExpiresIn < 1 || *req.ExpiresIn > maxNotifyExpiresIn) {
		http.Error(w, `{"error":"expiresIn must be 1 to 900 seconds"}`, http.StatusBadRequest)
		return
	}

	// Distinct push `type` so wallets route (and OLD wallets IGNORE) a
	// voucher-only request instead of mis-handling it as a sign-in — the
	// mis-route crashed the connect flow on a missing appHost.
	pushType := "auth-request"
	if req.Mode == "voucher-only" {
		pushType = "voucher-request"
	}
	// Build Expo push message
	pushData := map[string]string{
		"type":      pushType,
		"sessionId": req.SessionID,
		"rpId":      req.RpID,
		"appName":   req.AppName,
		"origin":    req.Origin,
		"brokerUrl": req.BrokerURL,
		"userAgent": r.Header.Get("User-Agent"),
		"clientIP":  callerAddress(r),
	}
	// Forward session-relay fields verbatim when present so the wallet
	// can attest the appHost and bootstrap the sealed-CBOR session
	// instead of falling back to a vanilla passkey against the IdP.
	if req.Mode != "" {
		pushData["mode"] = req.Mode
	}
	if req.SdkPub != "" {
		pushData["sdkPub"] = req.SdkPub
	}
	if req.AppHost != "" {
		pushData["appHost"] = req.AppHost
	}
	if req.Nonce != "" {
		pushData["nonce"] = req.Nonce
	}
	// Expo push `data` values must be strings; encode the host list as a
	// JSON array string. The wallet JSON-parses it back.
	if len(req.ExtraAppHosts) > 0 {
		if enc, err := json.Marshal(req.ExtraAppHosts); err == nil {
			pushData["extraAppHosts"] = string(enc)
		}
	}
	if req.ClientID != "" {
		pushData["clientId"] = req.ClientID
	}
	if req.DescriptorHash != "" {
		pushData["descriptorHash"] = req.DescriptorHash
	}
	if req.Sid != "" {
		pushData["sid"] = req.Sid
	}
	if req.Mode == "voucher-only" {
		if site := siteOrigin(req.Site); site != "" {
			pushData["site"] = site
		}
		// Push data values are strings: the consent as a JSON string.
		if req.Spend != nil {
			if enc, err := json.Marshal(req.Spend); err == nil {
				pushData["spend"] = string(enc)
			}
		}
	}
	pushMsg := map[string]interface{}{
		"to":   req.PushToken,
		"data": pushData,
	}
	// When the caller stops waiting: the wallet keeps the request until
	// then, and the push service drops a push it could not deliver in time.
	// Push data values are strings.
	if req.ExpiresIn != nil {
		pushData["expiresAt"] = strconv.FormatInt(time.Now().Unix()+*req.ExpiresIn, 10)
		pushMsg["ttl"] = *req.ExpiresIn
	}

	displayName := req.AppName
	if displayName == "" {
		displayName = req.RpID
	}
	pushMsg["sound"] = "default"
	if req.Mode == "voucher-only" {
		// Incremental session extension: no sign-in ceremony, one
		// biometric approval to voucher an additional enclave host.
		pushMsg["title"] = "Approval request"
		pushMsg["body"] = displayName + " wants to add a secure back-end to your session"
	} else {
		pushMsg["title"] = "Sign-in request"
		pushMsg["body"] = displayName + " wants to sign you in"
	}

	pushBody, _ := json.Marshal(pushMsg)

	pushReq, err := http.NewRequest("POST", expoPushURL, bytes.NewReader(pushBody))
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	pushReq.Header.Set("Content-Type", "application/json")
	pushReq.Header.Set("Accept", "application/json")
	// Sent only to the push service, never echoed or logged.
	if expoAccessToken != "" {
		pushReq.Header.Set("Authorization", "Bearer "+expoAccessToken)
	}

	resp, err := http.DefaultClient.Do(pushReq)
	if err != nil {
		log.Printf("expo push failed: %v", err)
		http.Error(w, `{"error":"push delivery failed"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "application/json")
	if resp.StatusCode >= 400 {
		// The status only: the answer may quote the request.
		log.Printf("expo push refused: status %d", resp.StatusCode)
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte(`{"error":"push service error"}`))
		return
	}
	w.Write([]byte(`{"status":"sent"}`))
}
