package admin

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/Privasys/idp/internal/appmessages"
	"github.com/Privasys/idp/internal/capasks"
	"github.com/Privasys/idp/internal/notifymute"
	"github.com/Privasys/idp/internal/push"
	"github.com/Privasys/idp/internal/pushseal"
	"io"
	"log"
	"net/http"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/Privasys/idp/internal/store"
)

// App-initiated wallet notifications. The management-service forwards a
// confidential app's request to notify one of its users; this endpoint
// resolves the user's push target and delivers an Expo push. The
// plaintext title/body NEVER carry user content (they transit Apple/
// Google/Expo); the payload travels as a sealed envelope to the
// wallet's registered X25519 key. A user without a sealing key gets the
// generic push with no payload — the wallet registers the key on its
// next start and later notifications carry data again.

// notifySealInfo domain-separates the HKDF derivation.
const notifySealInfo = "privasys-notify-v1"

// sealToWallet encrypts payload to the wallet's X25519 public key:
// base64url( eph_pub(32) || nonce(24) || XChaCha20-Poly1305(payload) ),
// key = HKDF-SHA256(X25519(eph, wallet_pub), info=notifySealInfo),
// AAD = the notification type. The wallet mirrors this exactly.
func sealToWallet(encPubB64, typ string, payload []byte) (string, error) {
	pubRaw, err := base64.RawURLEncoding.DecodeString(encPubB64)
	if err != nil || len(pubRaw) != 32 {
		return "", errInvalidKey
	}
	curve := ecdh.X25519()
	walletPub, err := curve.NewPublicKey(pubRaw)
	if err != nil {
		return "", err
	}
	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := ephPriv.ECDH(walletPub)
	if err != nil {
		return "", err
	}
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte(notifySealInfo)), key); err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nil, nonce, payload, []byte(typ))
	out := make([]byte, 0, 32+len(nonce)+len(ct))
	out = append(out, ephPriv.PublicKey().Bytes()...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.RawURLEncoding.EncodeToString(out), nil
}

var errInvalidKey = errors.New("wallet sealing key must be base64url of 32 raw bytes")

// maxSealedV2 bounds an X-Wing-sealed payload in a push (base64url
// characters). Push services cap a notification at about 4 KB with its
// title and fields; a larger one is sent without its payload, which the
// wallet completes from the list when the message waits there.
const maxSealedV2 = 3000

// notifyTitleBody maps a notification type to the generic, PII-free
// text shown by the OS. appName is the platform-verified display name
// of the attested app that sent the notification.
func notifyTitleBody(typ, appName string) (string, string) {
	if appName == "" {
		appName = "A confidential app"
	}
	switch typ {
	case "share-request":
		return appName, "Someone requested access to something you shared."
	case "share-decision":
		return appName, "There is an update on your access request."
	case appmessages.Type:
		// HandleNotify sets the body from the kind; this is the fallback.
		return appName, appmessages.BannerBody("")
	case "capability-request":
		// The push cannot say what kind (only the wallet, inside the attested
		// channel, learns that), so the banner stays generic.
		return appName, "Asks for access to something of yours."
	default:
		return appName, "You have a new notification."
	}
}

// HandleNotify handles POST /admin/notify (static admin token; called
// by the management-service on behalf of an attested app).
//
//	Request:  {"sub","type","payload":{...},"app_id","app_name","app_host"}
//
// app_host is the app's verified host, named by the control plane (its live
// custom domain, or its platform hostname), never by the app.
//
//	Response: 200 {"status":"sent"|"sent-unsealed"|"stored"|"muted"} |
//	          404 no push target | 502 push delivery failed
//
// "stored": nothing was pushed, but the holder's wallet lists what was sent (a
// request, an invitation, a form, an approval or an access request), so the
// app must not treat it as lost. 404 and 502 mean nothing of it is kept.
//
// asks, when non-nil, remembers each capability request for the holder's
// wallet to list, so an ask survives a push that never arrived or was swiped
// away (internal/capasks).
//
// mutes, when non-nil, drops a notification from an app the holder silenced;
// see internal/notifymute.
// HolderResolver names the account behind the subject an app sees, through
// the relationship row the holder's sign-in to that app wrote (internal/
// sessions/holders.go), or ok=false: the IdP keeps no map from a subject back
// to an account. For an app whose client shares the account id as its
// subject, the subject IS the account and the resolver checks it exists.
type HolderResolver func(sub, appID string) (userID string, ok bool)

// msgs, when non-nil, keeps an app-message that waits on the holder (a request
// or an invitation) for the wallet to list; see internal/appmessages.
func HandleNotify(db *store.DB, adminToken string, asks *capasks.Store, mutes *notifymute.Service, holders HolderResolver, msgs *appmessages.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkAdmin(w, r, adminToken) {
			return
		}
		var req struct {
			Sub     string          `json:"sub"`
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
			AppID   string          `json:"app_id"`
			AppName string          `json:"app_name"`
			AppHost string          `json:"app_host"`
			// The app's platform hostname: the one the wallet can attest,
			// where a form's answer goes. app_host may be a custom domain.
			AppPlatformHost string `json:"app_platform_host"`
			// The app's short name, which its platform hostname is built from.
			AppSlug string `json:"app_slug"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Sub == "" || req.Type == "" {
			writeError(w, http.StatusBadRequest, "sub and type are required")
			return
		}
		// An app message must say what kind it is, and may link only to a
		// path. Checked first, so an app learns its mistake from the status
		// whoever it addressed.
		kind := ""
		if req.Type == appmessages.Type {
			k, err := appmessages.Parse(req.Payload)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			kind = k
		}
		// A form is checked the same way, against the component vocabulary
		// the wallet draws (internal/appmessages/form.go). Its answer goes to
		// the attested platform host, so without one there is no form.
		var form appmessages.Form
		if req.Type == appmessages.FormType {
			k, f, err := appmessages.ParseFormPayload(req.Payload)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if !appmessages.HostIsApp(req.AppPlatformHost, req.AppSlug) {
				writeError(w, http.StatusBadRequest, "a form needs the app's platform host, exactly <app name>.apps[.test].privasys.org")
				return
			}
			kind, form = k, f
		}
		// An approval is checked the same way, and needs the same attested
		// host: its answer goes there, and the wallet confirms it there.
		var approval appmessages.Approval
		isApproval := req.Type == appmessages.ApprovalType
		if isApproval {
			a, err := appmessages.ParseApprovalPayload(req.Payload)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if !appmessages.HostIsApp(req.AppPlatformHost, req.AppSlug) {
				writeError(w, http.StatusBadRequest, "an approval needs the app's platform host, exactly <app name>.apps[.test].privasys.org")
				return
			}
			// Presence is built in a second step; until then an app learns it here,
			// not from a holder stuck on a screen that cannot complete.
			if a.Assurance == appmessages.AssuranceGovPresence {
				writeError(w, http.StatusBadRequest, "assurance gov-presence is not available yet; use device")
				return
			}
			kind, approval = "request", a
		}
		// The subject the app addressed, before it is resolved to an account:
		// a form's answer names the person in the app's own terms.
		appSub := req.Sub
		// An app knows the holder by its own subject; everything below is
		// keyed by account. The only way from one to the other is the
		// relationship the holder's sign-in to this app created, and a holder
		// who removed the app is unreachable: a 404 the control plane reports
		// as "no push target", which tells the app nothing new.
		if holders != nil {
			userID, ok := holders(req.Sub, req.AppID)
			if !ok {
				writeError(w, http.StatusNotFound, "no push target for user")
				return
			}
			req.Sub = userID
		}
		// The holder silenced this app. A 200, so the control plane reports
		// success to the app: it has nothing to retry, and a refusal would
		// tell it something about the holder. The body says what happened; the
		// control plane reads only the status and never forwards the body.
		if mutes.Silenced(req.Sub, req.AppID, req.Type) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "muted"})
			return
		}
		// Recorded before the push target is looked up: a holder whose push
		// token is missing is exactly the one who can only find the ask by
		// listing it.
		var capReq struct {
			Nonce   string `json:"nonce"`
			AppHost string `json:"app_host"`
		}
		isCapReq := req.Type == "capability-request" &&
			json.Unmarshal(req.Payload, &capReq) == nil && capReq.Nonce != "" && capReq.AppHost != ""
		kept := false
		if isCapReq && asks != nil {
			kept = true
			asks.Put(req.Sub, capReq.Nonce, capReq.AppHost, req.AppID, req.AppName)
		}

		targets := db.GetPushTargets(req.Sub)

		// A request or an invitation is kept for the wallet to list, sealed to
		// the holder's key, before the push target is checked: a holder with no
		// push token is exactly the one who can only find it by listing.
		messageID := ""
		isForm := req.Type == appmessages.FormType
		if msgs != nil && (appmessages.Waits(kind) || isForm || isApproval) {
			id := appmessages.NewID()
			// One copy per phone with an X-Wing push key, sealed to that key
			// and bound to this message. The X25519 copy only for phones
			// without one (older wallets): a phone with an X-Wing key is
			// never handed an X25519 copy made for it.
			sealed := ""
			byTag := map[string]string{}
			for _, t := range targets {
				if t.XWingPub != "" && t.DeviceTag != "" {
					if sl, err := pushseal.Seal(t.XWingPub, req.Type, req.Sub, t.DeviceTag, id, req.Payload); err == nil {
						byTag[t.DeviceTag] = sl
					}
					continue
				}
				if sealed == "" && t.EncPub != "" {
					if sl, err := sealToWallet(t.EncPub, req.Type, req.Payload); err == nil {
						sealed = sl
					}
				}
			}
			m := appmessages.Message{
				ID: id, Type: req.Type, Kind: kind, AppID: req.AppID, AppName: req.AppName, AppHost: req.AppHost,
				Sealed: sealed, SealedByTag: byTag,
			}
			if isForm {
				m.FormID, m.FormDigest, m.Actions = form.ID, form.Digest, form.Actions
				m.PlatformHost, m.AppSub, m.AppSlug = req.AppPlatformHost, appSub, req.AppSlug
			}
			if isApproval {
				m.FormID, m.FormDigest, m.Actions = approval.ID, approval.Digest, appmessages.Decisions
				m.ActDigest, m.Assurance, m.TTL = approval.ActDigest, approval.Assurance, approval.TTL
				m.PlatformHost, m.AppSub, m.AppSlug = req.AppPlatformHost, appSub, req.AppSlug
			}
			id, err := msgs.Put(req.Sub, m)
			if err != nil {
				log.Printf("admin/notify: could not keep app message: %v", err)
			}
			messageID = id
			kept = kept || id != ""
		}

		// Kept for the wallet to list, but not pushed: said as such, so the app
		// neither drops what the holder can still answer nor sends it again.
		if len(targets) == 0 && kept {
			writeJSON(w, http.StatusOK, map[string]string{"status": "stored"})
			return
		}
		if len(targets) == 0 {
			writeError(w, http.StatusNotFound, "no push target for user")
			return
		}

		// Every phone of the holder gets it. A phone with an X-Wing push key
		// gets the payload sealed to that key alone, bound to a push id; a
		// phone without one (an older wallet), sealed to the identity's
		// X25519 key as before.
		pushID := messageID
		if pushID == "" {
			pushID = appmessages.NewID()
		}
		title, body := notifyTitleBody(req.Type, req.AppName)
		if req.Type == appmessages.Type || req.Type == appmessages.FormType {
			body = appmessages.BannerBody(kind)
		}
		if isApproval {
			body = "Asks you to approve something."
		}
		status := "sent-unsealed"
		delivered := 0
		for _, t := range targets {
			data := map[string]string{"type": req.Type, "app_id": req.AppID}
			// A capability request carries ONLY a nonce and the host to fetch it
			// from, in the clear: the wallet learns everything that matters (the
			// key being authorised included) inside the attested channel to that
			// host. The nonce is single use and expires in minutes.
			if isCapReq {
				data["nonce"] = capReq.Nonce
				data["app_host"] = capReq.AppHost
			}
			// An app message names the host the platform verified (the wallet
			// links only there), its kind, and the listed copy to dismiss once
			// opened. The path and anything presented stay sealed.
			if req.Type == appmessages.Type || req.Type == appmessages.FormType || isApproval {
				data["kind"] = kind
				// The verified name the banner already shows, for the screen a
				// tap opens before the wallet has listed the message.
				data["app_name"] = req.AppName
				if req.Type == appmessages.FormType || isApproval {
					data["app_platform_host"] = req.AppPlatformHost
					data["app_slug"] = req.AppSlug
				}
				if req.AppHost != "" {
					data["app_host"] = req.AppHost
				}
				if messageID != "" {
					data["message_id"] = messageID
				}
			}
			if t.XWingPub != "" && t.DeviceTag != "" {
				if len(req.Payload) > 0 {
					// A key that will not seal costs this phone its payload,
					// never the holder's other phones their push.
					sealed, err := pushseal.Seal(t.XWingPub, req.Type, req.Sub, t.DeviceTag, pushID, req.Payload)
					if err != nil {
						log.Printf("admin/notify: X-Wing seal failed for %s: %v", req.Type, err)
					} else if len(sealed) <= maxSealedV2 {
						data["sealed_v2"] = sealed
						data["push_id"] = pushID
						status = "sent"
					} else {
						log.Printf("admin/notify: %s payload too large for a push (%d), sent without it", req.Type, len(sealed))
					}
				}
			} else if t.EncPub != "" && len(req.Payload) > 0 {
				sealed, err := sealToWallet(t.EncPub, req.Type, req.Payload)
				if err != nil {
					log.Printf("admin/notify: seal failed for %s: %v", req.Type, err)
					writeError(w, http.StatusInternalServerError, "seal failed")
					return
				}
				data["sealed"] = sealed
				status = "sent"
			}
			if err := push.Notify(r.Context(), db, req.Sub, push.Message{
				Token: t.Token, Title: title, Body: body, Data: data,
			}); err != nil {
				log.Printf("admin/notify: push send failed: %v", err)
				continue
			}
			delivered++
		}
		if delivered == 0 && kept {
			writeJSON(w, http.StatusOK, map[string]string{"status": "stored"})
			return
		}
		if delivered == 0 {
			writeError(w, http.StatusBadGateway, "push delivery failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": status})
	}
}
