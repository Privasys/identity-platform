// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package recovery

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
)

type mailTransport func(*http.Request) (int, string)

func (f mailTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// The log names the kind of mail and the outcome. The person it goes to, the
// inviter, the invitation and Microsoft's answer stay out of it.
func TestMailLogsNameTheKindOnly(t *testing.T) {
	const to, inviter = "guardian@example.com", "Some Inviter"
	cases := []struct {
		name                string
		tokenCode, sendCode int
		tokenBody, sendBody string
		sent                bool
		wantLog             string
	}{
		{"sent", 200, 202, `{"access_token":"tok","expires_in":3600}`, "", true, "[recovery] guardian invitation email sent"},
		{"refused", 200, 403, `{"access_token":"tok","expires_in":3600}`, "answer-text for " + to, false, "status 403"},
		{"no token", 401, 0, `{"error":"invalid_client","error_description":"answer-text"}`, "", false, "invalid_client"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _, mux := devicesTestHandler(t)
			mux.HandleFunc("POST /guardians/invite", h.HandleInviteGuardianByEmail)
			h.mailer = &Mailer{TenantID: "t", ClientID: "c", ClientSecret: "s", Sender: "no-reply@example.org"}

			var mail string
			was := mailHTTP
			mailHTTP = &http.Client{Transport: mailTransport(func(r *http.Request) (int, string) {
				if strings.HasSuffix(r.URL.Path, "/token") {
					return c.tokenCode, c.tokenBody
				}
				b, _ := io.ReadAll(r.Body)
				mail = string(b)
				return c.sendCode, c.sendBody
			})}
			var out bytes.Buffer
			log.SetOutput(&out)
			t.Cleanup(func() { mailHTTP = was; log.SetOutput(os.Stderr) })

			rec := call(mux, "POST", "/guardians/invite", `{"guardian_email":"`+to+`","user_name":"`+inviter+`"}`, "wallet:alice-ai")
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"email_sent":true`) != c.sent {
				t.Fatalf("invite: %d %s", rec.Code, rec.Body)
			}
			if c.tokenCode == 200 && !strings.Contains(mail, to) {
				t.Fatalf("the mail does not name its recipient: %s", mail)
			}
			if !strings.Contains(out.String(), c.wantLog) {
				t.Errorf("log = %q, want %q", out.String(), c.wantLog)
			}
			for _, no := range []string{to, inviter, "recovery guardian invitation", "invite?token=", "answer-text", "tok\""} {
				if strings.Contains(out.String(), no) {
					t.Errorf("the log has %q: %s", no, out.String())
				}
			}
		})
	}
}
