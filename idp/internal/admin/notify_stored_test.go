// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/idp/internal/appmessages"
	"github.com/Privasys/idp/internal/capasks"
	"github.com/Privasys/idp/internal/store"
)

func notifyStatus(t *testing.T, h http.HandlerFunc, body string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, operatorsRequest("POST", "/admin/notify", strings.NewReader(body)))
	var out struct{ Status string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Status
}

// Kept for the wallet to list but not pushed is a 200 "stored": the app must
// not drop what the holder can still answer. Nothing kept stays a 404.
func TestWhatTheWalletListsWithoutAPushIsStored(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msgs, err := appmessages.New(db.DB)
	if err != nil {
		t.Fatal(err)
	}

	request := `{"sub":"holder","type":"app-message","app_id":"` + mutedApp +
		`","app_name":"Some App","app_host":"app.example.org","payload":{"kind":"request","path":"/r/1"}}`
	if code, status := notifyStatus(t, HandleNotify(db, testAdminToken, nil, nil, nil, msgs), request); code != http.StatusOK || status != "stored" {
		t.Fatalf("kept request: %d %q, want 200 stored", code, status)
	}
	// The same request with nowhere to keep it: nothing for the holder to find.
	if code, _ := notifyStatus(t, HandleNotify(db, testAdminToken, nil, nil, nil, nil), request); code != http.StatusNotFound {
		t.Fatalf("unkept request: %d, want 404", code)
	}

	ask := `{"sub":"holder","type":"capability-request","app_id":"` + mutedApp +
		`","app_name":"Some App","payload":{"nonce":"n1","app_host":"app.example.org"}}`
	if code, status := notifyStatus(t, HandleNotify(db, testAdminToken, capasks.New(), nil, nil, nil), ask); code != http.StatusOK || status != "stored" {
		t.Fatalf("kept access request: %d %q, want 200 stored", code, status)
	}
	if code, _ := notifyStatus(t, HandleNotify(db, testAdminToken, nil, nil, nil, nil), ask); code != http.StatusNotFound {
		t.Fatalf("unkept access request: %d, want 404", code)
	}
}
