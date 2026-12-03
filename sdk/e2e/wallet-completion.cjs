// A wallet sign-in the status poll sees complete before the wallet's relay
// answer keeps what only that answer carries (the push token), and a relay
// that never answers still completes. Run after `npm run build`:
// `node e2e/wallet-completion.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><div id="gate" style="height:640px"></div><script src="/client.js"></script></body></html>';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = () => `${b64({ alg: 'ES256' })}.${b64({ sub: 'u', sid: 's1', aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const TOKEN = 'ExponentPushToken[phone]';
const HINTS = 'privasys_device_hints';
const answer = JSON.stringify({ type: 'auth-result', sessionToken: 't', pushToken: TOKEN, deviceLabel: 'Work phone' });

(async () => {
  const browser = await chromium.launch();

  // One sign-in in a browser of its own. `relay(ws, authenticate)` plays the
  // wallet once the page is connected; `push` remembers a wallet first.
  const run = async ({ relay, push, mobile, onceShown }) => {
    const ctx = await browser.newContext(mobile
      ? { userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/140.0.0.0 Mobile Safari/537.36' } : {});
    await ctx.addInitScript(() => {
      const attach = Element.prototype.attachShadow;
      Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
    });
    let authenticated = 0;
    let notified = 0;
    let completions = 0;
    await ctx.routeWebSocket(/broker\.test/, (ws) => relay(ws, () => { authenticated = Date.now(); }));
    await ctx.route('https://**/*', async (r) => {
      const u = new URL(r.request().url());
      const json = (o) => r.fulfill({ contentType: 'application/json', headers: { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }, body: JSON.stringify(o) });
      if (u.host === 'broker.test') {
        if (u.pathname.endsWith('/notify') && r.request().method() === 'POST') notified++;
        return json({});
      }
      if (u.host !== 'idp.test') return r.fulfill({ status: 404, body: '' });
      switch (u.pathname) {
        case '/auth/v1/': return r.fulfill({ contentType: 'text/html', body: framePage });
        case '/auth/v1/privasys-auth-frame.iife.js': return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
        case '/client.js': return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
        case '/site': return r.fulfill({ contentType: 'text/html', body: sitePage });
        case '/wallet/platforms': return json({ platforms: [{ audience: 'privasys-platform' }] });
        case '/auth/social/providers': return json({ providers: [] });
        case '/authorize': return json({ session_id: 'sess1', poll_url: 'https://idp.test/session/status?session_id=sess1', qr_payload: 'https://idp.test/qr?p=abc', requested_attributes: [] });
        case '/session/status': return json(authenticated ? { authenticated: true, redirect_uri: 'https://idp.test/cb?code=c1' } : { authenticated: false });
        case '/session/complete': completions++; return json({ code: 'c1' });
        case '/token': return json({ access_token: jwt(), refresh_token: 'r1', expires_in: 3600 });
        default: return json({});
      }
    });
    const page = await ctx.newPage();
    await page.goto('https://idp.test/site');
    if (push) {
      await page.evaluate(([k, t]) => localStorage.setItem(k, JSON.stringify(
        [{ pushToken: t, brokerUrl: 'wss://broker.test/relay', label: 'Work phone', updatedAt: Date.now() }])), [HINTS, TOKEN]);
    }
    await page.evaluate(() => {
      window.settled = null;
      window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: 'Example', brokerUrl: 'wss://broker.test/relay' });
      window.auth.connect({ container: document.getElementById('gate'), methods: ['wallet'] })
        .then((s) => { window.settled = { method: s.method }; }, (e) => { window.settled = { error: e.message }; });
    });
    const gate = page.frameLocator('#gate iframe');
    // Without a remembered wallet the gate waits for the person to choose.
    if (!push) await gate.getByRole('button', { name: /Privasys (ID|Wallet)/i }).first().click({ timeout: 5000 }).catch(() => undefined);
    let asked = false;
    let shown = '';
    for (let i = 0; i < 300 && !(await page.evaluate(() => window.settled)); i++) {
      const trust = gate.getByRole('button', { name: /trust|^yes/i });
      if (await trust.count().catch(() => 0)) {
        asked = true;
        await trust.first().click({ timeout: 1000 }).catch(() => undefined);
      }
      shown = await gate.locator('[data-privasys-auth]').evaluate((h) => [...h.shadowRoot.children].filter((c) => c.tagName !== 'STYLE').map((c) => c.textContent).join(' '), null, { timeout: 500 }).catch(() => shown);
      if (onceShown && onceShown.test(shown)) break;
      await page.waitForTimeout(100);
    }
    const { settled, stored } = await page.evaluate(() => ({ settled: window.settled, stored: { ...localStorage } }));
    const session = Object.entries(stored).filter(([k]) => k !== HINTS).map(([, v]) => v).join();
    const result = { matched: !!onceShown && onceShown.test(shown), settled, asked, notified, completions, took: Date.now() - authenticated,
      sessionHasToken: session.includes(TOKEN), remembered: (stored[HINTS] || '').includes(TOKEN) };
    if (process.env.DEBUG) console.log(result, Object.keys(stored), settled ? '' : shown);
    await ctx.close();
    return result;
  };
  // The passkey assertion lands at once; the relay answer is up to the test.
  const signIn = (then) => (ws, authenticate) => { setTimeout(authenticate, 500); if (then) then(ws); };

  // The answer comes well after the first poll that sees the sign-in.
  const late = await run({ relay: signIn((ws) => setTimeout(() => ws.send(answer), 7500)) });
  assert.deepEqual(late.settled, { method: 'wallet' }, 'a QR sign-in completes');
  assert.ok(late.sessionHasToken, 'and its session has the push token of the late relay answer');
  assert.ok(late.asked && late.remembered, 'and the person is asked to trust the device, which is remembered');

  const closed = await run({ relay: signIn((ws) => setTimeout(() => ws.close({ code: 1011 }), 5000)) });
  assert.deepEqual(closed.settled, { method: 'wallet' }, 'a relay that closes after the sign-in does not fail it');
  assert.ok(closed.took < 10000, 'and is not waited for: ' + closed.took);

  const dropped = await run({ mobile: true, relay: (ws, authenticate) => {
    setTimeout(() => ws.close({ code: 1011 }), 1000);
    setTimeout(authenticate, 6000);
  } });
  assert.deepEqual(dropped.settled, { method: 'wallet' }, 'a relay that drops before the person approves does not end the sign-in');

  const ended = await run({ relay: (ws, authenticate) => {
    setTimeout(() => ws.close({ code: 1000 }), 1000);
    setTimeout(authenticate, 4000);
  } });
  assert.deepEqual(ended.settled, { method: 'wallet' }, 'nor does one that closes normally without an answer');

  const refused = await run({ onceShown: /the wallet refused/, relay: (ws) => {
    setTimeout(() => ws.send(JSON.stringify({ type: 'auth-error', message: 'the wallet refused' })), 1000);
  } });
  assert.ok(refused.matched, 'an error the wallet reports is shown');

  const silent = await run({ relay: signIn() });
  assert.deepEqual(silent.settled, { method: 'wallet' }, 'a relay that never answers still completes');
  assert.ok(!silent.sessionHasToken, 'without a push token');

  const phone = await run({ mobile: true, relay: signIn() });
  assert.deepEqual(phone.settled, { method: 'wallet' }, 'a relay lost in the app switch on a phone still completes');
  assert.ok(phone.took < 10000, 'after a short wait: ' + phone.took);

  const push = await run({ push: true, relay: signIn() });
  assert.equal(push.notified, 1, 'the remembered wallet is notified');
  assert.deepEqual(push.settled, { method: 'wallet' }, 'a push sign-in whose relay never answers completes');
  assert.ok(push.sessionHasToken, 'and its session keeps the push token the notification went to');

  console.log('wallet-completion: all checks passed');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
