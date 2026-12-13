// A page's copy of the SDK and the sign-in frame tell each other when they no
// longer fit: a frame that no longer serves this client makes connect() fail
// with an SdkVersionError naming what to update, not with a timeout.
// Run after `npm run build`: `node e2e/sdk-version.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
// A frame from the future: it speaks protocol 9 and serves clients from 9 on.
const futureFrame = '<!doctype html><html><body><script>window.parent.postMessage({ type: "privasys:ready", protocol: 9, minClient: 9 }, "*");</script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  await ctx.route('https://**/*', async (r) => {
    const u = new URL(r.request().url());
    if (u.host === 'idp.test' && u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: futureFrame });
    if (u.host === 'site-a.test') {
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      return r.fulfill({ contentType: 'text/html', body: sitePage });
    }
    return r.fulfill({ status: 404, body: '' });
  });
  const page = await ctx.newPage();
  const errors = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  await page.goto('https://site-a.test/');
  const started = Date.now();
  const out = await page.evaluate(async () => {
    const f = new window.Privasys.AuthFrame({ clientId: 'c1', appName: 'Site', authOrigin: 'https://idp.test' });
    try {
      await f.app('app.example.test');
      return { ok: true };
    } catch (e) {
      return { name: e.name, side: e.side, message: e.message, isClass: e instanceof window.Privasys.SdkVersionError };
    }
  });
  const took = Date.now() - started;
  assert.equal(out.isClass, true, JSON.stringify(out));
  assert.equal(out.side, 'client');
  assert.match(out.message, /too old/);
  assert.ok(took < 10_000, `failed fast, not by timeout (${took} ms)`);
  assert.ok(errors.some((e) => /too old/.test(e)), 'the console says it too');
  const viaConnect = await page.evaluate(async () => {
    const f = new window.Privasys.AuthFrame({ clientId: 'c1', appName: 'Site', authOrigin: 'https://idp.test' });
    try { await f.connect(); return { ok: true }; } catch (e) { return { isClass: e instanceof window.Privasys.SdkVersionError }; }
  });
  assert.equal(viaConnect.isClass, true, 'connect() says it the same way');
  await browser.close();
  console.log('sdk-version: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
