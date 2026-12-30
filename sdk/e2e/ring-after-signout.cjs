// A sign-in after a sign-out notifies the wallet the site remembered at the
// last sign-in, also when the site's storage holds an older session of
// another client: what that one holds may reach no phone any more, and the
// answer to a notification never says so. With "Not now", nothing is notified.
// $OLD_CLIENT (a file) runs it with a site's own older client.
// Run after `npm run build`: `node e2e/ring-after-signout.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { createECDH, randomBytes } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync(process.env.OLD_CLIENT || 'dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><div id="gate"></div><script src="/client.js"></script></body></html>';
const FRESH = 'prh1.' + 'A'.repeat(22);
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = () => `${b64({ alg: 'none' })}.${b64({ sub: 'u', sid: 'sid-1', aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const encPub = createECDH('prime256v1').generateKeys().toString('base64url');

(async () => {
  const browser = await chromium.launch();
  const failures = [];
  const scenario = async (name, { older, trust }, expected) => {
    const ctx = await browser.newContext();
    const rung = [];
    let answering = true;
    let signedIn = false;
    try {
      await ctx.addInitScript(() => {
        const attach = Element.prototype.attachShadow;
        Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
      });
      await ctx.routeWebSocket(/broker\.test/, (ws) => {
        if (answering) setTimeout(() => {
          signedIn = true;
          ws.send(JSON.stringify({ type: 'auth-result', sessionToken: 't', pushToken: 'ExponentPushToken[phone]', reachHandle: FRESH,
            sessionRelay: { sessionId: randomBytes(16).toString('base64url'), encPub, expiresAt: Math.floor(Date.now() / 1000) + 900 } }));
        }, 500);
      });
      await ctx.route('https://**/*', async (r) => {
        const req = r.request();
        const u = new URL(req.url());
        const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: CORS, body: JSON.stringify(o) }).catch(() => undefined);
        if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
        if (u.pathname.endsWith('/notify')) {
          const body = JSON.parse(req.postData() || '{}');
          rung.push(`${u.host} ${body.handle ?? body.pushToken}`);
          return json({ ok: true });
        }
        if (u.host === 'site.test') return r.fulfill(u.pathname === '/client.js' ? { contentType: 'text/javascript', body: clientBundle } : { contentType: 'text/html', body: sitePage });
        if (u.host !== 'idp.test') return json({}, 404);
        switch (u.pathname) {
          case '/auth/v1/': return r.fulfill({ contentType: 'text/html', body: framePage });
          case '/auth/v1/privasys-auth-frame.iife.js': return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
          case '/wallet/platforms': return json({ platforms: [{ audience: 'privasys-platform' }] });
          case '/session/client-origin': return json({ allowed: true });
          case '/auth/social/providers': return json({ providers: [] });
          case '/authorize': signedIn = false; return json({ session_id: 's' + Math.random(), poll_url: 'https://idp.test/session/status', qr_payload: 'https://idp.test/qr?p=a', requested_attributes: [] });
          case '/session/status': return json(signedIn ? { authenticated: true, redirect_uri: 'https://idp.test/cb?code=c' } : { authenticated: false });
          case '/session/complete': return json({ code: 'c' });
          case '/token': return json({ access_token: jwt(), refresh_token: 'rt', expires_in: 3600 });
          default: return json({});
        }
      });
      const page = await ctx.newPage();
      await page.goto('https://site.test/');
      if (older) {
        await page.evaluate(() => new Promise((resolve) => {
          const f = document.createElement('iframe'); f.src = 'https://idp.test/auth/v1/?seed'; f.onload = () => resolve(); document.body.append(f); window.__seed = f;
        }));
        await page.frames().find((f) => f.url().endsWith('?seed')).evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify([s])), {
          token: jwt(), rpId: 'privasys.id', authenticatedAt: Date.now() - 86_400_000, refreshToken: 'old', scope: 'openid', platform: 'privasys-platform',
          clientId: 'another-client', method: 'wallet', wallet: true, brokerUrl: 'wss://broker.test/relay', pushToken: older });
        await page.evaluate(() => window.__seed.remove());
      }
      const start = () => page.evaluate(() => {
        window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Chat', methods: ['wallet'],
          brokerUrl: 'wss://broker.test/relay', container: document.getElementById('gate'), presentation: 'page' });
        window.connected = null;
        window.auth.connect().then((s) => { window.connected = s.method; }, (e) => { window.connected = 'error:' + e.message; });
      });
      const connected = () => page.evaluate(() => window.connected);
      // Presses a button of the gate, whichever frame draws it.
      const press = async (label) => {
        for (let i = 0; i < 60; i++) {
          for (const f of page.frames()) {
            const button = f.getByRole('button', { name: label });
            if (await button.count().catch(() => 0)) return button.first().click();
          }
          await page.waitForTimeout(100);
        }
        throw new Error('no button ' + label);
      };
      await start();
      await press(/Continue with/);
      await press(trust ? /^Trust/ : /Not now/);
      for (let i = 0; i < 60 && !(await connected()); i++) await page.waitForTimeout(100);
      assert.equal(await connected(), 'wallet');
      assert.deepEqual(rung, [], 'the first sign-in scans the code');
      await page.evaluate(() => window.auth.signOut());
      await page.reload();
      answering = false;
      await start();
      for (let i = 0; i < 30 && !rung.length; i++) await page.waitForTimeout(100);
      assert.deepEqual(rung, expected);
      console.log('ok   ' + name);
    } catch (e) {
      failures.push(name);
      console.error(`FAIL ${name}\n${e.stack || e}`);
    } finally {
      await ctx.close();
    }
  };
  const ring = [`idp.test ${FRESH}`];
  await Promise.all([
    scenario('a remembered phone', { trust: true }, ring),
    scenario('beside an older session with a replaced handle', { trust: true, older: 'prh1.' + 'D'.repeat(22) }, ring),
    scenario('beside an older session with a phone token', { trust: true, older: 'ExponentPushToken[old]' }, ring),
    scenario('Not now: nothing is notified', { trust: false }, []),
    scenario('Not now, beside an older session: nothing is notified', { trust: false, older: 'ExponentPushToken[old]' }, []),
  ]);
  await browser.close();
  if (failures.length) { console.error(`${failures.length} failed`); process.exit(1); }
  console.log('ring after sign-out: all cases passed');
})().catch((e) => { console.error(e); process.exit(1); });
