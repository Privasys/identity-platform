// The SDK's languages, end to end: a frame built with a test manifest that
// pins a French pack and a German one that does not match its pin.
//  - the page names a language (AuthFrameConfig.locale); the gate draws in
//    it, with lang set, and the page gets its screens' words from the frame;
//  - setLocale() redraws an open gate; a pack that fails its pin leaves the
//    words in English; a tag not on the list fetches nothing;
//  - packs come from the identity provider's own origin, with no cookies.
// Run after `npm run build`: `node e2e/locale.cjs`.
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert/strict');
const { createHash } = require('crypto');
const esbuild = require(process.cwd() + '/node_modules/esbuild');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const en = JSON.parse(fs.readFileSync('src/i18n/en-GB.json', 'utf8'));
// Every word marked, so any English left on the gate shows.
const fr = Object.fromEntries(Object.entries(en).map(([k, v]) => [k, v ? `[fr] ${v}` : v]));
const frBytes = JSON.stringify(fr);
const deBytes = JSON.stringify(Object.fromEntries(Object.entries(en).map(([k, v]) => [k, v ? `[de] ${v}` : v])));
const VERSION = 'e2e0000000000000';

(async () => {
  // The frame, as built, but trusting the test manifest.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'privasys-i18n-'));
  const manifest = path.join(dir, 'manifest.ts');
  fs.writeFileSync(manifest, `export const PACKS_VERSION = '${VERSION}';\n` +
    `export const PACK_DIGESTS = Object.freeze({ fr: '${sha256(frBytes)}', de: '${'0'.repeat(64)}' });\n`);
  const built = await esbuild.build({
    entryPoints: ['src/frame-host/index.ts'], bundle: true, format: 'iife', write: false, target: 'es2020', logLevel: 'warning',
    plugins: [{ name: 'test-manifest', setup(b) { b.onResolve({ filter: /^\.\/manifest$/ }, (a) => (a.importer.endsWith('load.ts') ? { path: manifest } : undefined)); } }],
  });
  const frameBundle = built.outputFiles[0].text;
  assert.ok(frameBundle.includes(VERSION), 'the test manifest is in the frame');
  const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
  const framePage = '<!doctype html><html lang="en"><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
  const sitePage = `<!doctype html><html><body><script>
    window.texts = [];
    addEventListener('message', (e) => { if (e.origin === 'https://idp.test' && e.data && e.data.type === 'privasys:texts') window.texts.push(e.data); });
  </script><script src="/client.js"></script></body></html>`;

  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  await ctx.addInitScript(() => {
    const attach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
  });
  await ctx.addCookies([{ name: 'sid', value: 'secret', domain: 'idp.test', path: '/', secure: true, sameSite: 'None' }]);
  const packRequests = [];
  await ctx.route('https://**/*', async (r) => {
    const u = new URL(r.request().url());
    if (u.host === 'idp.test') {
      if (u.pathname.startsWith('/i18n/')) {
        packRequests.push({ path: u.pathname, cookie: (await r.request().allHeaders()).cookie || '' });
        if (u.pathname === `/i18n/sdk/${VERSION}/fr.json`) return r.fulfill({ contentType: 'application/json', body: frBytes });
        if (u.pathname === `/i18n/sdk/${VERSION}/de.json`) return r.fulfill({ contentType: 'application/json', body: deBytes });
        return r.fulfill({ status: 404, body: '' });
      }
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/wallet/platforms') return r.fulfill({ contentType: 'application/json', body: '{"platforms":[{"audience":"privasys-platform"}]}' });
      if (u.pathname === '/authorize') return r.fulfill({ contentType: 'application/json', body: JSON.stringify({
        session_id: 'sess1', poll_url: 'https://idp.test/session/status?session_id=sess1',
        qr_payload: 'https://idp.test/qr?p=abc', requested_attributes: [] }) });
      if (u.pathname === '/auth/social/providers') return r.fulfill({ contentType: 'application/json', body: '{"providers":[]}' });
      return r.fulfill({ contentType: 'application/json', body: '{}' });
    }
    if (u.host === 'site-a.test') {
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      return r.fulfill({ contentType: 'text/html', body: sitePage });
    }
    return r.fulfill({ status: 404, body: '' });
  });

  let failures = 0;
  const check = (name, ok, detail) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  [' + detail + ']' : ''}`); if (!ok) failures++; };
  const page = await ctx.newPage();
  await page.goto('https://site-a.test/');
  const gateState = async () => {
    for (const f of page.frames().filter((x) => x.url().startsWith('https://idp.test/auth/v1/'))) {
      const s = await f.evaluate(() => {
        const host = document.querySelector('[data-privasys-auth]');
        const r = host && host.shadowRoot;
        if (!r) return null;
        const text = [...r.children].filter((c) => c.tagName !== 'STYLE').map((c) => c.textContent).join(' ').replace(/\s+/g, ' ').trim();
        return { text, lang: host.getAttribute('lang'), doc: document.documentElement.lang };
      }).catch(() => null);
      if (s) return s;
    }
    return null;
  };
  const waitFor = async (fn, ms = 6000) => {
    const end = Date.now() + ms;
    for (;;) {
      const v = await fn();
      if (v || Date.now() > end) return v;
      await page.waitForTimeout(100);
    }
  };

  // 1. A page that names French: the page gets its words, the gate draws in French.
  await page.evaluate(() => {
    window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: 'Example', locale: 'fr-CA', methods: ['wallet'] });
    window.auth.onSessionChange(() => undefined);
  });
  const texts = await waitFor(() => page.evaluate(() => window.texts[window.texts.length - 1] || null));
  check('the page gets its screens\' words from the frame, in French', texts && texts.locale === 'fr' && texts.texts['legal.terms'] === '[fr] Terms of Service',
    texts && `${texts.locale} ${texts.texts['legal.terms']}`);
  check('the page gets only the words it draws', texts && !Object.keys(texts.texts).some((k) => k.startsWith('gate.')), texts && String(Object.keys(texts.texts).length));
  await page.evaluate(() => { window.connecting = window.auth.connect().catch((e) => String(e)); });
  let g = await waitFor(async () => { const s = await gateState(); return s && s.text ? s : null; });
  check('the gate draws in French', g && /\[fr\]/.test(g.text) && !/(^|\s)(Scan with Privasys Wallet|Connecting you to Privasys ID)/.test(g.text), g && g.text.slice(0, 160));
  check('the gate and its document say lang="fr"', g && g.lang === 'fr' && g.doc === 'fr', g && `${g.lang} ${g.doc}`);

  // 2. setLocale to German, whose pack does not match its pin: English, and the page is told.
  await page.evaluate(() => window.auth.setLocale('de'));
  g = await waitFor(async () => { const s = await gateState(); return s && !/\[fr\]/.test(s.text) ? s : null; });
  check('a pack that fails its pin leaves the gate in English', g && !/\[(fr|de)\]/.test(g.text) && g.lang === 'en-GB', g && `${g.lang} ${g.text.slice(0, 120)}`);
  const back = await waitFor(() => page.evaluate(() => { const t = window.texts[window.texts.length - 1]; return t && t.locale === 'en-GB' ? t : null; }));
  check('the page is told English', back && back.texts['legal.terms'] === 'Terms of Service');

  // 3. setLocale back to French: the open gate is drawn again.
  await page.evaluate(() => window.auth.setLocale('fr'));
  g = await waitFor(async () => { const s = await gateState(); return s && /\[fr\]/.test(s.text) ? s : null; });
  check('setLocale draws the open gate again', g && g.lang === 'fr', g && g.lang);

  // 4. A tag not on the list, or not a tag at all.
  const before = packRequests.length;
  await page.evaluate(() => window.auth.setLocale('ja'));
  await page.waitForTimeout(500);
  const bad = await page.evaluate(() => { try { window.auth.setLocale('../fr'); return 'accepted'; } catch (e) { return e.message; } });
  check('a page cannot name something that is not a language tag', /BCP-47/.test(bad), bad);
  check('a language with no pack fetches nothing', packRequests.length === before, String(packRequests.length - before));
  g = await gateState();
  check('and reads in English', g && g.lang === 'en-GB' && !/\[fr\]/.test(g.text), g && g.lang);

  // 5. Where packs came from.
  const paths = [...new Set(packRequests.map((p) => p.path))].sort();
  check('packs are fetched by their list entry only', JSON.stringify(paths) === JSON.stringify([`/i18n/sdk/${VERSION}/de.json`, `/i18n/sdk/${VERSION}/fr.json`]), paths.join(' '));
  check('with no cookies', packRequests.every((p) => !p.cookie), packRequests.map((p) => p.cookie).join('|'));
  // Control: the same origin's fetch with credentials would carry the cookie.
  const idp = page.frames().find((f) => f.url().startsWith('https://idp.test/auth/v1/'));
  await idp.evaluate(() => fetch('/i18n/control.json', { credentials: 'include' }).catch(() => null));
  check('(control: a credentialed fetch would carry it)', packRequests.some((p) => p.path === '/i18n/control.json' && /sid=secret/.test(p.cookie)));

  await browser.close();
  fs.rmSync(dir, { recursive: true, force: true });
  if (failures) {
    console.error(`locale: ${failures} check(s) failed`);
    process.exit(1);
  }
  console.log('locale: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
