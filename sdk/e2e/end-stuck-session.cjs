// A wallet session that holds only a reach handle (SDK 1.10 and 1.11.0 stored
// it so) cannot have an app approved: the relay knows no handle, and a site
// with an older client offers only a retry. The frame ends that session when
// an approval is asked for, so a reload brings the sign-in back.
//  - only that session: every other one, and every other failure, keeps it;
//  - a session that ended (here, or by a sign-out) while a renewal was in
//    flight stays ended, and a newer sign-in is not overwritten by one;
//  - every tab of the site is told;
//  - with a site's own older client ($OLD_CLIENT, a file): the approval is
//    asked, a reload brings the QR sign-in, and the app opens.
// Run after `npm run build`: `node e2e/end-stuck-session.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { createECDH, randomBytes } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync(process.env.OLD_CLIENT || 'dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const HANDLE = 'prh1.AAAAAAAAAAAAAAAAAAAAAA';
const PHONE = 'ExponentPushToken[phone]';
const APP = 'updated.test';
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (n = 0) => `${b64({ alg: 'none' })}.${b64({ sub: 'u', sid: 'sid-1', n, aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const encPub = createECDH('prime256v1').generateKeys();
const voucher = (round) => Buffer.concat([Buffer.from([0xaa]), ...[...Array(10).keys()].map((k) =>
  k === 6 ? Buffer.concat([Buffer.from([k, 0x58, 65]), encPub]) : Buffer.from([k, k === 0 ? round : 0]))]).toString('base64url');
// What 1.11.0 left after a sign-in and a renewal: the renewed token carries no
// wallet marker, the record does.
const STUCK = { rpId: 'privasys.id', refreshToken: 'rt-0', scope: 'openid offline_access', platform: 'privasys-platform',
  clientId: 'site', method: 'wallet', wallet: true, pushToken: HANDLE, brokerUrl: 'wss://broker.test/relay' };

(async () => {
  const browser = await chromium.launch();
  const failures = [];
  const scenario = async (name, session, run, opts = {}) => {
    const ctx = await browser.newContext();
    try {
      await ctx.addInitScript(() => {
        const attach = Element.prototype.attachShadow;
        Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
      });
      const st = { grants: 0, signIns: 0, authenticated: false };
      await ctx.routeWebSocket(/broker\.test/, (ws) => setTimeout(() => {
        st.signIns++; st.authenticated = true;
        ws.send(JSON.stringify({ type: 'auth-result', sessionToken: 't', pushToken: PHONE, reachHandle: HANDLE,
          sessionRelay: { sessionId: randomBytes(16).toString('base64url'), encPub: encPub.toString('base64url'), expiresAt: Math.floor(Date.now() / 1000) + 900 } }));
      }, 600));
      await ctx.route('https://**/*', async (r) => {
        const req = r.request();
        const u = new URL(req.url());
        const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: CORS, body: JSON.stringify(o) }).catch(() => undefined);
        if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
        if (u.host === 'broker.test') return json({}, u.pathname.endsWith('/notify') ? (opts.notify ?? 200) : 200);
        if (u.host === APP) return json({ session_id: randomBytes(16).toString('base64url'), enc_pub: encPub.toString('base64url'), sub: 'u', ...(st.signIns ? {} : { encauth_reject: 'workload-changed' }) });
        if (u.host === 'site.test') return r.fulfill(u.pathname === '/client.js' ? { contentType: 'text/javascript', body: clientBundle } : { contentType: 'text/html', body: sitePage });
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
          case '/token': {
            const refresh = new URLSearchParams(req.postData() || '').get('grant_type') === 'refresh_token';
            const n = ++st.grants;
            if (refresh) await new Promise((res) => setTimeout(res, 1200));
            return json({ access_token: jwt(n), refresh_token: `rt-${n}`, expires_in: 3600 });
          }
          case '/sessions/sid-1/encauth/use': return json({ v: 1, payload: voucher(st.signIns), hw_sig: '', idp_sig: '' });
          default: return json({});
        }
      });
      const page = await ctx.newPage();
      await page.goto('https://site.test/');
      // Reads or writes the frame's own storage, partitioned under the site.
      const inFrame = async (fn, arg) => {
        await page.evaluate(() => new Promise((resolve) => {
          const f = document.createElement('iframe'); f.src = 'https://idp.test/auth/v1/?t'; f.onload = () => resolve(); document.body.append(f); window.__t = f;
        }));
        const out = await page.frames().find((f) => f.url().endsWith('?t')).evaluate(fn, arg);
        await page.evaluate(() => window.__t.remove());
        return out;
      };
      const write = (s) => inFrame((v) => localStorage.setItem('privasys_sessions', JSON.stringify(v)), [s]);
      const stored = () => inFrame(() => JSON.parse(localStorage.getItem('privasys_sessions') || '[]')[0] ?? null);
      await write({ token: jwt(), authenticatedAt: Date.now(), ...session });
      const start = (p) => p.evaluate(async () => {
        window.changes = [];
        window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Chat', methods: ['wallet'], brokerUrl: 'wss://broker.test/relay' });
        window.auth.onSessionChange((s) => window.changes.push(!!s));
        window.connected = null;
        window.auth.connect().then((s) => { window.connected = s.method; }, (e) => { window.connected = 'error:' + e.message; });
      });
      // A message to the persistent frame, as a page's client sends it.
      const send = (msg, answer) => page.evaluate(([m, a]) => new Promise((resolve) => {
        const win = [...document.querySelectorAll('iframe')].find((f) => f.src.startsWith('https://idp.test/auth/v1/')).contentWindow;
        const id = 'raw-' + Math.random();
        addEventListener('message', (e) => { if (e.source === win && e.data?.type === a && e.data.id === id) resolve(e.data); });
        win.postMessage({ ...m, id, clientId: 'site' }, 'https://idp.test');
      }), [msg, answer]);
      const approve = () => send({ type: 'privasys:voucher-request', host: APP, appName: 'Chat' }, 'privasys:voucher-request:response');
      const renew = () => send({ type: 'privasys:renew-session' }, 'privasys:renew-session:response');
      const signOut = () => send({ type: 'privasys:clear-session' }, 'privasys:session-cleared');
      const until = async (pred, what, ms = 15000) => {
        for (const end = Date.now() + ms; ;) {
          const v = await pred();
          if (v) return v;
          if (Date.now() > end) throw new Error('timed out: ' + what);
          await page.waitForTimeout(100);
        }
      };
      await start(page);
      await until(() => page.evaluate(() => window.connected), 'the restored session');
      await run({ ctx, page, st, start, stored, write, approve, renew, signOut, until });
      console.log('ok', name);
    } catch (e) {
      failures.push(name);
      console.log('FAIL', name, '-', e.message.split('\n')[0]);
    } finally { await ctx.close(); }
  };
  const keeps = (name, session, error, opts) => scenario(name, session, async (t) => {
    const r = await t.approve();
    assert.match(r.error, error);
    assert.ok(await t.stored(), 'the session is kept');
    assert.deepEqual(await t.page.evaluate(() => window.changes.filter((c) => !c)), [], 'and the page is told of no end');
  }, opts);

  const cases = [
    () => scenario('a handle-only wallet session ends', STUCK, async (t) => {
      const other = await t.ctx.newPage();
      await other.goto('https://site.test/');
      await t.start(other);
      await t.until(() => other.evaluate(() => window.connected), 'the second tab');
      const r = await t.approve();
      assert.deepEqual(Object.keys(r).sort(), ['error', 'id', 'type'], 'the page gets the same reply as before');
      assert.equal(r.error, 'no-push');
      assert.equal(await t.stored(), null, 'the session is gone');
      await t.until(() => t.page.evaluate(() => window.changes.at(-1) === false), 'the page to be told');
      await t.until(() => other.evaluate(() => window.changes.at(-1) === false), 'the second tab to be told');
    }),
    () => keeps('a wallet session with no push token stays', { ...STUCK, pushToken: undefined }, /^no-push$/),
    () => keeps('a passkey session stays', { ...STUCK, method: 'passkey', wallet: false }, /^no-push$/),
    () => keeps('a social session stays', { ...STUCK, method: 'social', wallet: false }, /^no-push$/),
    () => keeps('a session with no relay stays', { ...STUCK, brokerUrl: '' }, /^no-push$/),
    () => keeps('a push that fails keeps the session', { ...STUCK, approvalToken: PHONE }, /^push failed/, { notify: 502 }),
    () => scenario('nothing ends it before an approval is asked', STUCK, async (t) => {
      await t.renew();
      assert.equal((await t.stored()).refreshToken, 'rt-1', 'it renews as any other');
    }),
    () => scenario('an end during a renewal stands', STUCK, async (t) => {
      const [, r] = await Promise.all([t.renew(), t.approve()]);
      assert.equal(r.error, 'no-push');
      await t.page.waitForTimeout(1500);
      assert.equal(await t.stored(), null, 'the renewal did not bring it back');
    }),
    () => scenario('a sign-out during a renewal stands', { ...STUCK, approvalToken: PHONE }, async (t) => {
      const renewing = t.renew();
      await t.until(() => t.st.grants === 1, 'the renewal to be in flight');
      await t.signOut();
      assert.equal(await t.stored(), null, 'signed out at once, without waiting for the renewal');
      await renewing;
      assert.equal(await t.stored(), null, 'and the renewal did not bring the session back');
      assert.equal(await t.page.evaluate(() => window.changes.at(-1)), false);
    }),
    () => scenario('a renewal never replaces a newer sign-in', { ...STUCK, approvalToken: PHONE }, async (t) => {
      const renewing = t.renew();
      await t.until(() => t.st.grants === 1, 'the renewal to be in flight');
      await t.write({ ...STUCK, token: jwt(99), authenticatedAt: Date.now(), refreshToken: 'rt-new', approvalToken: PHONE });
      await renewing;
      assert.equal((await t.stored()).refreshToken, 'rt-new');
    }),
    () => scenario('an older client gets its sign-in back on reload', STUCK, async (t) => {
      const dialog = () => t.page.evaluate(() => {
        const h = [...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === 'dialog');
        return h ? h.shadowRoot.textContent : '';
      });
      await t.page.evaluate((host) => { window.auth.app(host).catch(() => undefined); }, APP);
      await t.until(async () => (await dialog()).includes('Approve the new version'), 'the approval screen');
      await t.page.evaluate(() => {
        const h = [...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === 'dialog');
        [...h.shadowRoot.querySelectorAll('button')].find((b) => b.textContent.includes('Approve in Privasys Wallet')).click();
      });
      await t.until(async () => (await dialog()).includes('Could not reach your wallet'), 'the unreachable screen');
      await t.page.reload();
      await t.start(t.page);
      let qr = false;
      await t.until(async () => {
        for (const f of t.page.frames().filter((x) => x.url().startsWith('https://idp.test/auth/v1/'))) {
          qr = await f.evaluate(() => {
            const root = document.querySelector('[data-privasys-auth]')?.shadowRoot;
            [...(root?.querySelectorAll('button') ?? [])].find((x) => /Trust this device|^OK$|Privasys (ID|Wallet)/.test(x.textContent))?.click();
            return !!root && [...root.querySelectorAll('svg')].some((s) => s.querySelectorAll('rect, path').length && s.getBoundingClientRect().width > 120);
          }).catch(() => false) || qr;
        }
        return t.page.evaluate(() => window.connected);
      }, 'the sign-in after the reload');
      assert.ok(qr, 'the sign-in shows its QR code');
      assert.equal(await t.page.evaluate(() => window.connected), 'wallet');
      assert.equal(await t.page.evaluate((h) => window.auth.app(h).then((c) => c.transport, (e) => 'error:' + e.message), APP), 'sealed', 'and the app opens');
      assert.equal((await t.stored()).approvalToken, PHONE, 'with the phone reachable for the next approval');
    }),
  ];
  // Four at a time.
  const queue = [...cases];
  await Promise.all([1, 2, 3, 4].map(async () => { for (let c; (c = queue.shift());) await c(); }));
  await browser.close();
  if (failures.length) { console.log('end-stuck-session: ' + failures.length + ' failed'); process.exit(1); }
  console.log('end-stuck-session: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
