// The frame renders in privasys.id's origin, so no value a page, a provider or
// a person can influence may ever be parsed as markup there. Markup is set in
// one place, el()'s trustedHtml, and only with constant markup: this test holds
// every use of it, and every other markup sink, to that. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

import { escapeHtml } from '../src/ui/qr-render';

function sources(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) return sources(p);
        return p.endsWith('.ts') ? [p] : [];
    });
}

const files = sources('src').map((p) => ({ p: p.replace(/\\/g, '/'), s: readFileSync(p, 'utf8') }));

// What may follow `trustedHtml:`: the icon constants, the QR code's SVG, and
// the provider icon lookup (constants, own keys only).
const ALLOWED_TRUSTED = /^(ICON_[A-Z_]+|renderQRSvg\([^)]*\)|socialIcon\([^)]*\)|icon)(?!\w)/;

test('every trustedHtml value is constant markup', () => {
    let seen = 0;
    for (const { p, s } of files) {
        for (const m of s.matchAll(/trustedHtml:\s*([^,}\n]+)/g)) {
            seen++;
            assert.match(m[1].trim(), ALLOWED_TRUSTED, `${p}: trustedHtml: ${m[1].trim()}`);
        }
    }
    assert.ok(seen > 10, 'the scan found the icon uses');
});

test('no other markup sink takes a value', () => {
    for (const { p, s } of files) {
        if (p.endsWith('src/ui/dom.ts')) continue;
        for (const m of s.matchAll(/\.innerHTML\s*=\s*([^;\n]+)/g)) {
            assert.equal(m[1].trim(), "''", `${p}: innerHTML = ${m[1].trim()}`);
        }
        for (const m of s.matchAll(/insertAdjacentHTML\([^,]+,\s*([^)]+)\)/g)) {
            // Constant markup only: a constant, or a choice between two.
            assert.match(m[1].trim(), /\?\s*[A-Z_]+\s*:\s*[A-Z_]+$|^[A-Z_]+$/, `${p}: insertAdjacentHTML(${m[1].trim()})`);
        }
        assert.doesNotMatch(s, /outerHTML\s*=|document\.write\(/, p);
        assert.doesNotMatch(s, /\{\s*html:\s|,\s*html:\s/, `${p}: el() takes trustedHtml, not html`);
    }
});

test('the brand line names the app as text', () => {
    const ui = files.find((f) => f.p.endsWith('src/ui/auth-ui.ts'))!.s;
    assert.doesNotMatch(ui, /<strong>\$\{/, 'no app name interpolated into markup');
});

test('the QR fallback escapes its payload', () => {
    assert.equal(escapeHtml(`<img src=x onerror="a('1')">&`), '&lt;img src=x onerror=&quot;a(&#39;1&#39;)&quot;&gt;&amp;');
});
