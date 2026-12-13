// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"html/template"
	"net/http"
	"regexp"

	"github.com/Privasys/idp/internal/site"
)

// The page a guardian invitation email links to. An email cannot link to the
// wallet's own scheme (mail clients do not make privasys-wallet:// clickable),
// so it links here, and this page offers the wallet link, plus the stores for
// someone who does not have the wallet yet. The token is a capability: the
// page shows it to no one and logs nothing; it only goes into the wallet link.

var inviteTokenShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

var invitePage = template.Must(template.New("invite").Parse(site.RenderString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex">
<title>Recovery guardian invitation · Privasys ID</title>
<!--site:style-->
<style>
  main { flex: 1; width: 100%; padding: 0 1.5rem; }
  .stores { display: flex; gap: 1.5rem; justify-content: center; font-size: 0.9rem; margin-top: 1rem; }
  .gap { margin-top: 1.5rem; }
</style>
</head>
<body>
<!--site:nav-->
<main>
<div class="page">
  <h1>You are invited to be a recovery guardian</h1>
  <p class="lead">Someone you know asked you to help them get back into their Privasys account if they ever lose their phone. Open the invitation in Privasys Wallet to accept or decline it.</p>
  <div class="actions">
    <a class="btn" href="{{.WalletLink}}">Open in Privasys Wallet</a>
  </div>
  <p class="hint gap">No wallet yet? Install it, then come back to this email and tap the link again.</p>
  <div class="stores">
    <a href="https://apps.apple.com/app/privasys-wallet/id6761209489">App Store</a>
    <a href="https://play.google.com/store/apps/details?id=org.privasys.wallet">Google Play</a>
  </div>
</div>
</main>
<!--site:footer-->
</body>
</html>
`)))

// HandleGuardianInvitePage serves GET /guardians/invite?token=...
func (h *Handler) HandleGuardianInvitePage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if !inviteTokenShape.MatchString(token) {
		http.Error(w, "This invitation link is not valid.", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = invitePage.Execute(w, struct{ WalletLink template.URL }{
		// The token is 32 hex characters (checked above), so nothing in it
		// needs escaping inside the URL.
		WalletLink: template.URL("privasys-wallet://account-recovery?invite=" + token),
	})
}
