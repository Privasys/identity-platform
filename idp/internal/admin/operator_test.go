// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
)

const testAdminToken = "the admin token of these tests.."

// operatorsRequest is a request that carries the admin token.
func operatorsRequest(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Header.Set("Authorization", "Bearer "+testAdminToken)
	return r
}
