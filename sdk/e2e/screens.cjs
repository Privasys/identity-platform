// The SDK's own screens (AuthFrameConfig.screens, the default), end to end
// against a mocked identity provider and mocked enclave hosts:
//  - an app whose code changed shows "Approve the new version", and nothing
//    reaches the phone before the person's tap;
//  - the tap sends the voucher-only push, shows "Check your phone" with its
//    countdown, and the channel opens once the wallet approved;
//  - "Not now" closes the screen, rejects app() with 'cancelled', pushes nothing;
//  - an enclave that does not answer shows "Trying again in", and opens once
//    it answers;
//  - screens: 'app' draws nothing.
// Screenshots go to $SCREENS_SHOTS when set. Run after `npm run build`:
// `node e2e/screens.cjs`.
const fs = require('fs');
const path = require('path');
const assert = require('assert/strict');
const { createECDH, randomBytes } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><h1>Some app</h1><script src="/client.js"></script></body></html>';
const shots = process.env.SCREENS_SHOTS || '';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwtFor = (aud, n) => `${b64({ alg: 'none' })}.${b64({ aud, exp: Math.floor(Date.now() / 1000) + 900, sid: 'sid-1', n })}.x`;
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'authorization, content-type',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
};
const encPub = createECDH('prime256v1').generateKeys();
// A voucher (CBOR map of 10, enc_pub at key 6); `round` tells two apart.
const voucher = (round) => Buffer.concat([Buffer.from([0xaa]), ...[...Array(10).keys()].map((k) =>
  k === 6 ? Buffer.concat([Buffer.from([k, 0x58, 65]), encPub]) : Buffer.from([k, k === 0 ? round : 0]))]).toString('base64url');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const notified = [];
  const tries = {};
  await ctx.route('https://**/*', async (r) => {
    const req = r.request();
    const u = new URL(req.url());
    if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
    if (u.host === 'idp.test') {
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/wallet/platforms') return r.fulfill({ contentType: 'application/json', body: '{"platforms":[{"audience":"privasys-platform"}]}' });
      if (u.pathname === '/session/client-origin') return r.fulfill({ contentType: 'application/json', body: '{"allowed":true}' });
      if (u.pathname === '/sessions/sid-1/encauth/use') {
        const { host } = JSON.parse(req.postData());
        const round = notified.filter((b) => b.appHost === host).length;
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({ v: 1, payload: voucher(round), hw_sig: '', idp_sig: '' }) });
      }
      return r.fulfill({ contentType: 'application/json', body: '{}' });
    }
    if (u.host === 'broker.test' && u.pathname === '/notify') {
      notified.push(JSON.parse(req.postData() || '{}'));
      return r.fulfill({ status: 200, headers: CORS, contentType: 'application/json', body: '{}' });
    }
    if (u.pathname === '/__privasys/session-bootstrap') {
      tries[u.host] = (tries[u.host] || 0) + 1;
      const ok = () => r.fulfill({ headers: CORS, contentType: 'application/json', body: JSON.stringify({
        session_id: randomBytes(16).toString('base64url'), enc_pub: encPub.toString('base64url'), sub: 'u' }) });
      // updated.test: the code changed until the wallet approves it again.
      if (u.host === 'updated.test' || u.host === 'declined.test' || u.host === 'quiet.test') {
        if (notified.some((b) => b.appHost === u.host)) return ok();
        return r.fulfill({ headers: CORS, contentType: 'application/json', body: JSON.stringify({ session_id: 'x', enc_pub: encPub.toString('base64url'), encauth_reject: 'workload-changed' }) });
      }
      // restarting.test answers on its second try.
      if (u.host === 'restarting.test' && tries[u.host] < 2) return r.fulfill({ status: 503, headers: CORS, body: '' });
      return ok();
    }
    if (u.host === 'site.test') {
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      return r.fulfill({ contentType: 'text/html', body: sitePage });
    }
    return r.fulfill({ status: 404, body: '' });
  });

  const page = await ctx.newPage();
  await page.goto('https://site.test/');
  await page.evaluate(() => new Promise((resolve) => {
    const f = document.createElement('iframe');
    f.src = 'https://idp.test/auth/v1/?seed';
    f.onload = () => resolve();
    document.body.append(f);
    window.__seed = f;
  }));
  const seed = page.frames().find((f) => f.url() === 'https://idp.test/auth/v1/?seed');
  await seed.evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify(s)), [{
    rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken: 'rt-0', scope: 'openid offline_access', platform: 'privasys-platform',
    clientId: 'site', token: jwtFor('privasys-platform', 0), method: 'wallet', wallet: true,
    pushToken: 'ExponentPushToken[x]', brokerUrl: 'wss://broker.test/relay',
  }]);
  await page.evaluate(() => window.__seed.remove());
  await page.evaluate(async () => {
    window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Privasys Drive', presentation: 'page' });
    await window.auth.connect();
  });

  // The screen's text, read through its (open) shadow root.
  const screenText = () => page.evaluate(() => {
    const host = [...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === 'dialog');
    return host ? host.shadowRoot.textContent : null;
  });
  const click = (label) => page.evaluate((label) => {
    const host = [...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === 'dialog');
    const b = [...host.shadowRoot.querySelectorAll('button')].find((x) => x.textContent.includes(label));
    if (!b) throw new Error('no button ' + label);
    b.click();
  }, label);
  const until = async (pred, ms = 8000) => {
    const end = Date.now() + ms;
    for (;;) {
      const v = await pred();
      if (v) return v;
      if (Date.now() > end) throw new Error('timed out waiting');
      await sleep(100);
    }
  };
  const shot = async (name) => { if (shots) await page.screenshot({ path: path.join(shots, name + '.png') }); };

  // ── An updated app: ask, then wait, then open ──
  await page.evaluate(() => { window.opened = window.auth.app('updated.test').then((c) => c.transport, (e) => 'error:' + e.message); });
  const ask = await until(async () => { const t = await screenText(); return t && t.includes('Approve the new version') && t; });
  assert.match(ask, /Privasys Drive has a new version/, 'the left panel says why');
  assert.match(ask, /Secured by Privasys ID/, 'the gate header and its seal');
  await shot('s1-new-version');
  await sleep(1200);
  assert.equal(notified.length, 0, 'nothing reaches the phone before the tap');
  await click('Approve in Privasys Wallet');
  const waiting = await until(async () => { const t = await screenText(); return t && t.includes('Check your phone') && t; });
  assert.match(waiting, /Time left\s*[0-2]:\d\d/, 'the wait shows its countdown');
  await shot('s4-waiting');
  assert.equal(notified.length, 1, 'one push after the tap');
  assert.equal(notified[0].mode, 'voucher-only');
  assert.equal(notified[0].appHost, 'updated.test');
  const transport = await until(() => page.evaluate(() => window.opened), 20000);
  assert.equal(transport, 'sealed', 'the channel opens once the wallet approved');
  assert.equal(await screenText(), null, 'and the screen is gone');

  // ── Not now ──
  await page.evaluate(() => { window.declined = window.auth.app('declined.test').then(() => 'opened', (e) => e.code + ':' + e.message); });
  await until(async () => (await screenText())?.includes('Not now'));
  await click('Not now');
  const declined = await until(() => page.evaluate(() => window.declined));
  assert.match(declined, /^cancelled:/, 'Not now rejects with cancelled: ' + declined);
  assert.equal(notified.filter((n) => n.appHost === 'declined.test').length, 0, 'and pushes nothing');
  assert.equal(await screenText(), null);

  // ── An enclave that does not answer yet ──
  await page.evaluate(() => { window.restarted = window.auth.app('restarting.test').then((c) => c.transport, (e) => 'error:' + e.message); });
  const retrying = await until(async () => { const t = await screenText(); return t && t.includes('Trying again in') && t; });
  assert.match(retrying, /is not responding/);
  await shot('s11-not-responding');
  assert.equal(await until(() => page.evaluate(() => window.restarted), 15000), 'sealed', 'it opens once the enclave answers');

  // ── Phones: one column, the explanation hidden ──
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => { window.quiet = window.auth.app('quiet.test').then(() => 'opened', (e) => e.code); });
  await until(async () => (await screenText())?.includes('Approve the new version'));
  await shot('s1-mobile');
  await click('Not now');
  await until(() => page.evaluate(() => window.quiet));

  // ── screens: 'app' draws nothing ──
  const own = await page.evaluate(async () => {
    window.auth.destroy();
    const a = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'X', screens: 'app' });
    await a.connect();
    const r = await a.app('quiet.test', { silent: true }).then(() => 'opened', (e) => e.message);
    return { r, dialogs: [...document.body.children].filter((e) => e.getAttribute('role') === 'dialog').length };
  });
  assert.match(own.r, /approval-required:workload-changed/);
  assert.equal(own.dialogs, 0, 'a page that draws its own screens gets none from the SDK');

  await browser.close();
  console.log('screens: ok');
})().catch((e) => { console.error(e); process.exit(1); });
