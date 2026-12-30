// An app asks for a new approval after a sign-in with a wallet that gives
// both a reach handle (its later sign-ins) and its phone's token:
//  - the approval is pushed to the phone's token, never to the handle, and the
//    app opens;
//  - a session that holds only a handle (stored before the two were kept
//    apart) cannot reach the phone: the screen offers a sign-in, not a retry
//    that fails the same way, and that sign-in approves the app that waits.
// Run after `npm run build`: `node e2e/approval-reach.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { createECDH, randomBytes } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const HANDLE = 'prh1.AAAAAAAAAAAAAAAAAAAAAA';
const PHONE = 'ExponentPushToken[phone]';
const APP = 'updated.test';
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = () => `${b64({ alg: 'none' })}.${b64({ sub: 'u', sid: 'sid-1', wallet: true, aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const encPub = createECDH('prime256v1').generateKeys();
const voucher = (round) => Buffer.concat([Buffer.from([0xaa]), ...[...Array(10).keys()].map((k) =>
  k === 6 ? Buffer.concat([Buffer.from([k, 0x58, 65]), encPub]) : Buffer.from([k, k === 0 ? round : 0]))]).toString('base64url');

(async () => {
  const browser = await chromium.launch();
  const open = async (seeded) => {
    const ctx = await browser.newContext();
    await ctx.addInitScript(() => {
      const attach = Element.prototype.attachShadow;
      Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
    });
    const st = { signIns: 0, approvals: 0, authenticated: false, pushes: [], sent: [] };
    // The wallet: answers every sign-in with both ways to reach it.
    await ctx.routeWebSocket(/broker\.test/, (ws) => setTimeout(() => {
      st.signIns++;
      st.authenticated = true;
      ws.send(JSON.stringify({ type: 'auth-result', sessionToken: 't', pushToken: PHONE, reachHandle: HANDLE, deviceLabel: 'Work phone',
        sessionRelay: { sessionId: randomBytes(16).toString('base64url'), encPub: encPub.toString('base64url'), expiresAt: Math.floor(Date.now() / 1000) + 900 } }));
    }, 800));
    await ctx.route('https://**/*', async (r) => {
      const req = r.request();
      const u = new URL(req.url());
      const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: CORS, body: JSON.stringify(o) });
      if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
      if (u.host === 'broker.test') {
        st.sent.push(req.postData() || '');
        if (u.pathname.endsWith('/notify')) { st.pushes.push(JSON.parse(req.postData())); st.approvals++; }
        return json({});
      }
      if (u.host === APP) {
        const ok = st.approvals > 0 || (seeded && st.signIns > 0);
        return json({ session_id: randomBytes(16).toString('base64url'), enc_pub: encPub.toString('base64url'), sub: 'u', ...(ok ? {} : { encauth_reject: 'workload-changed' }) });
      }
      if (u.host === 'site.test') return r.fulfill(u.pathname === '/client.js'
        ? { contentType: 'text/javascript', body: clientBundle } : { contentType: 'text/html', body: sitePage });
      if (u.host !== 'idp.test') return json({}, 404);
      switch (u.pathname) {
        case '/auth/v1/': return r.fulfill({ contentType: 'text/html', body: framePage });
        case '/auth/v1/privasys-auth-frame.iife.js': return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
        case '/wallet/platforms': return json({ platforms: [{ audience: 'privasys-platform' }] });
        case '/session/client-origin': return json({ allowed: true });
        case '/auth/social/providers': return json({ providers: [] });
        case '/authorize': return json({ session_id: 'sess1', poll_url: 'https://idp.test/session/status?session_id=sess1', qr_payload: 'https://idp.test/qr?p=abc', requested_attributes: [] });
        case '/session/status': return json(st.authenticated ? { authenticated: true, redirect_uri: 'https://idp.test/cb?code=c1' } : { authenticated: false });
        case '/session/complete': return json({ code: 'c1' });
        case '/token': return json({ access_token: jwt(), refresh_token: 'r1', expires_in: 3600 });
        case '/sessions/sid-1/encauth/use': return json({ v: 1, payload: voucher(st.approvals + st.signIns), hw_sig: '', idp_sig: '' });
        default: return json({});
      }
    });
    const page = await ctx.newPage();
    await page.goto('https://site.test/');
    if (seeded) {
      await page.evaluate(() => new Promise((resolve) => {
        const f = document.createElement('iframe'); f.src = 'https://idp.test/auth/v1/?seed'; f.onload = () => resolve(); document.body.append(f); window.__seed = f;
      }));
      await page.frames().find((f) => f.url().endsWith('?seed')).evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify(s)), [{
        rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken: 'rt-0', scope: 'openid offline_access', platform: 'privasys-platform',
        clientId: 'site', token: jwt(), method: 'wallet', wallet: true, pushToken: HANDLE, brokerUrl: 'wss://broker.test/relay' }]);
      await page.evaluate(() => window.__seed.remove());
    }
    await page.evaluate(() => {
      window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Chat', methods: ['wallet'], brokerUrl: 'wss://broker.test/relay' });
      window.signed = null;
      window.auth.connect().then((s) => { window.signed = s.method; }, (e) => { window.signed = 'error:' + e.message; });
    });
    const until = async (pred, what, ms = 20000) => {
      const end = Date.now() + ms;
      for (;;) {
        const v = await pred();
        if (v) return v;
        if (Date.now() > end) throw new Error('timed out: ' + what);
        await page.waitForTimeout(100);
      }
    };
    // Clicks through the gate (choose the wallet, trust the device) while it is up.
    const throughGate = (done) => until(async () => {
      for (const f of page.frames().filter((x) => x.url().startsWith('https://idp.test/auth/v1/'))) {
        await f.evaluate(() => {
          const root = document.querySelector('[data-privasys-auth]')?.shadowRoot;
          const b = [...(root?.querySelectorAll('button') ?? [])].find((x) => /Trust this device|^OK$|Privasys (ID|Wallet)/.test(x.textContent));
          b?.click();
        }).catch(() => undefined);
      }
      return done();
    }, 'the sign-in');
    const screen = () => page.evaluate(() => {
      const h = [...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === 'dialog');
      return h ? { text: h.shadowRoot.textContent, buttons: [...h.shadowRoot.querySelectorAll('button')].map((b) => b.textContent) } : null;
    });
    const click = (label) => page.evaluate((l) => {
      const h = [...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === 'dialog');
      [...h.shadowRoot.querySelectorAll('button')].find((x) => x.textContent.includes(l)).click();
    }, label);
    const signed = await throughGate(() => page.evaluate(() => window.signed));
    assert.equal(signed, 'wallet', 'signed in: ' + signed);
    await page.evaluate((host) => { window.opened = null; window.auth.app(host).then((c) => { window.opened = c.transport; }, (e) => { window.opened = 'error:' + e.message; }); }, APP);
    await until(async () => (await screen())?.text.includes('Approve the new version'), 'the approval screen');
    await click('Approve in Privasys Wallet');
    return { ctx, page, st, until, throughGate, screen, click, opened: () => page.evaluate(() => window.opened) };
  };

  // ── Today's wallet: the approval reaches the phone ──
  const now = await open(false);
  assert.equal(await now.until(now.opened, 'the app to open'), 'sealed', 'the app opens after the approval');
  assert.deepEqual(now.st.pushes.map((p) => [p.mode, p.appHost, p.pushToken]), [['voucher-only', APP, PHONE]], 'one push, to the phone\'s own token');
  assert.ok(!now.st.sent.join().includes('prh1.'), 'the relay never sees the handle');
  await now.ctx.close();

  // ── A session with only a handle: a way out, not a dead end ──
  const old = await open(true);
  const s = await old.until(async () => { const v = await old.screen(); return v?.text.includes('Could not reach your wallet') && v; }, 'the unreachable screen');
  assert.ok(s.buttons.some((b) => b.includes('Sign in again')), 'it offers a sign-in: ' + s.buttons);
  assert.ok(!s.buttons.some((b) => b.includes('Try again')), 'not a retry that fails the same way');
  assert.equal(old.st.pushes.length, 0);
  await old.click('Sign in again');
  assert.equal(await old.throughGate(old.opened), 'sealed', 'that sign-in opens the app');
  assert.equal(old.st.signIns, 1);
  assert.equal(old.st.pushes.length, 0, 'with no further approval asked');
  assert.ok(!old.st.sent.join().includes('prh1.'), 'and the relay never sees the handle');
  await old.ctx.close();

  console.log('approval-reach: all checks passed');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
