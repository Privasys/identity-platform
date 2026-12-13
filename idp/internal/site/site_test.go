// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package site

import (
	"strings"
	"testing"
)

func TestRenderFillsEveryMarker(t *testing.T) {
	out := RenderString("<head><!--site:style--></head><body><!--site:nav--><!--site:footer--></body>")
	if strings.Contains(out, "<!--site:") {
		t.Fatalf("a marker is left: %s", out)
	}
	for _, want := range []string{"--brand-green", `class="navbar"`, `class="footer"`, "/fonts/inter/inter.css"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestRenderRefusesAnUnstyledPage(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a page without the style marker was rendered")
		}
	}()
	Render([]byte("<html></html>"))
}
