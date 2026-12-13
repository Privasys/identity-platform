// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package site is the privasys.id site design: one stylesheet, navbar and
// footer for every page the identity provider serves, so they read as the
// same site as the landing page and there is one copy to keep in step.
//
// A page carries markers that Render replaces once, at startup:
//
//	<!--site:style-->   the stylesheet, as a <style> element
//	<!--site:nav-->     the navbar (a page with its own, such as /account, omits it)
//	<!--site:footer-->  the footer
//
// The stylesheet goes inline, so no page needs another route or request.
package site

import (
	"bytes"
	_ "embed"
	"strings"
)

//go:embed site.css
var css string

// Head is what replaces <!--site:style-->: the site's font and stylesheet.
func Head() string {
	return `<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="preload" href="/fonts/inter/InterVariable.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/fonts/inter/inter.css">
<style>
` + css + `</style>`
}

// Brand is the navbar's logo and name.
const Brand = `<a class="navbar-brand" href="/">
      <svg viewBox="0 0 500 500" width="22" height="22" aria-hidden="true">
        <path d="M100 0H450L0 450V100A100 100 0 0 1 100 0Z" fill="#34E89E"/>
        <path d="M500 50V400A100 100 0 0 1 400 500H50L500 50Z" fill="#00BCF2"/>
        <polygon points="0,500 50,500 500,50 500,0" fill="var(--bg)"/>
      </svg>
      <span>Privasys</span>
    </a>`

// Nav is the navbar of a page with no account menu.
const Nav = `<nav class="navbar">
  <div class="navbar-inner">
    ` + Brand + `
    <div class="navbar-links">
      <a class="hide-sm" href="/how-it-works/">How it works</a>
      <a class="hide-sm" href="https://store.privasys.org">Apps</a>
      <a href="https://docs.privasys.org">Docs</a>
      <a class="navbar-connect" href="/account">Account</a>
    </div>
  </div>
</nav>`

// Footer is the site's footer.
const Footer = `<footer class="footer">
  <div class="footer-inner">
    <span class="footer-copy">&copy; 2026 Privasys Ltd. All rights reserved.</span>
    <div class="footer-links">
      <a href="https://privasys.org">privasys.org</a>
      <a href="https://privasys.org/legal/privacy/">Privacy</a>
      <a href="https://privasys.org/legal/terms/">Terms</a>
      <a href="https://github.com/privasys" target="_blank" rel="noopener noreferrer">GitHub</a>
    </div>
  </div>
</footer>`

// Render fills a page's markers. A page must carry <!--site:style-->: a page
// without it would be unstyled, so Render panics at startup instead.
func Render(page []byte) []byte {
	if !bytes.Contains(page, []byte("<!--site:style-->")) {
		panic("site: a page without <!--site:style-->")
	}
	r := strings.NewReplacer(
		"<!--site:style-->", Head(),
		"<!--site:nav-->", Nav,
		"<!--site:footer-->", Footer,
	)
	return []byte(r.Replace(string(page)))
}

// RenderString is Render for a page held as a string (a template's source).
func RenderString(page string) string { return string(Render([]byte(page))) }
