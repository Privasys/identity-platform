// A sign-in over a session the browser still holds ends the refresh token it
// replaces, once the new session is stored, and never the one it keeps.
// Run after `npm run build`: `node e2e/replaced-signin.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync(process.env.OLD_FRAME || 'dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><div id="gate" style="height:640px"></div><script src="/client.js"></script></body></html>';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (n) => `${b64({ alg: 'ES256' })}.${b64({ sub: 'u', sid: 's1', n, aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const record = (refreshToken, clientId = 'c1') => ({ token: jwt(refreshToken), rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken, scope: 'openid offline_access',
  platform: 'privasys-platform', clientId, method: 'wallet', wallet: true });

(async () => {
  const browser = await chromium.launch();
  // One sign-in in a browser that holds `held`. `during` runs before the
  // identity provider answers with the refresh token `gives` (none: refuses).
  const signIn = async ({ held, gives, during }) => {
    const ctx = await browser.newContext();
    await ctx.addInitScript(() => {
      const attach = Element.prototype.attachShadow;
      Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
    });
    const page = await ctx.newPage();
    const read = () => page.evaluate(() => JSON.parse(localStorage.getItem('privasys_sessions') || '[]').map((s) => `${s.clientId}:${s.refreshToken}`).sort());
    const write = (list) => page.evaluate((v) => localStorage.setItem('privasys_sessions', JSON.stringify(v)), list);
    const ended = [];
    let authenticated = false;
    let exchanged = false;
    await ctx.routeWebSocket(/broker\.test/, (ws) => {
      setTimeout(() => { authenticated = true; ws.send(JSON.stringify({ type: 'auth-result', sessionToken: 't' })); }, 300);
    });
    await ctx.route('https://**/*', async (r) => {
      const u = new URL(r.request().url());
      const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }, body: JSON.stringify(o) });
      if (u.host !== 'idp.test') return json({});
      switch (u.pathname) {
        case '/auth/v1/': return r.fulfill({ contentType: 'text/html', body: framePage });
        case '/auth/v1/privasys-auth-frame.iife.js': return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
        case '/client.js': return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
        case '/site': return r.fulfill({ contentType: 'text/html', body: sitePage });
        case '/wallet/platforms': return json({ platforms: [{ audience: 'privasys-platform' }] });
        case '/auth/social/providers': return json({ providers: [] });
        case '/authorize': return json({ session_id: 'sess1', poll_url: 'https://idp.test/session/status?session_id=sess1', qr_payload: 'https://idp.test/qr?p=abc', requested_attributes: [] });
        case '/session/status': return json(authenticated ? { authenticated: true, redirect_uri: 'https://idp.test/cb?code=c1' } : { authenticated: false });
        case '/session/complete': return json({ code: 'c1' });
        case '/token':
          assert.equal(new URLSearchParams(r.request().postData()).get('grant_type'), 'authorization_code');
          if (during) await write(during);
          exchanged = true;
          return gives ? json({ access_token: jwt(gives), refresh_token: gives, expires_in: 3600 }) : json({ error: 'invalid_grant' }, 400);
        case '/session/revoke-token': {
          const form = new URLSearchParams(r.request().postData());
          ended.push({ token: form.get('token'), client: form.get('client_id'), stored: await read() });
          return r.fulfill({ status: 200, body: '' });
        }
        default: return json({});
      }
    });
    await page.goto('https://idp.test/site');
    await write(held);
    await page.evaluate(() => {
      window.settled = null;
      const auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: 'Example', brokerUrl: 'wss://broker.test/relay' });
      auth.connect({ container: document.getElementById('gate'), methods: ['wallet'] })
        .then(() => { window.settled = 'signed in'; }, (e) => { window.settled = e.message; });
    });
    const gate = page.frameLocator('#gate iframe');
    await gate.getByRole('button', { name: /Privasys (ID|Wallet)/i }).first().click({ timeout: 5000 }).catch(() => undefined);
    for (const end = Date.now() + 15000; !(gives ? await page.evaluate(() => window.settled) : exchanged);) {
      if (Date.now() > end) throw new Error('the sign-in did not finish: ' + await gate.locator('[data-privasys-auth]').evaluate((h) => h.shadowRoot.textContent.slice(-300), null, { timeout: 500 }).catch((e) => e.message));
      await page.waitForTimeout(50);
    }
    await page.waitForTimeout(500);
    const out = { ended, stored: await read(), settled: await page.evaluate(() => window.settled) };
    if (process.env.DEBUG) console.log(JSON.stringify(out));
    await ctx.close();
    return out;
  };

  const cases = {
    'the replaced token ends, after the new session is stored': async () => {
      const { ended, stored } = await signIn({ held: [record('r0')], gives: 'r1' });
      assert.deepEqual(stored, ['c1:r1']);
      assert.deepEqual(ended, [{ token: 'r0', client: 'c1', stored: ['c1:r1'] }]);
    },
    'the token a renewal left during the sign-in ends': async () => {
      const { ended } = await signIn({ held: [record('r0')], during: [record('r7')], gives: 'r1' });
      assert.deepEqual(ended.map((e) => e.token), ['r7']);
    },
    'the same token is kept': async () => {
      const { ended, stored } = await signIn({ held: [record('r0')], gives: 'r0' });
      assert.deepEqual([ended, stored], [[], ['c1:r0']]);
    },
    'a sign-in that fails ends nothing': async () => {
      const { ended, stored } = await signIn({ held: [record('r0')] });
      assert.deepEqual([ended, stored], [[], ['c1:r0']]);
    },
    'the session of another client is left alone': async () => {
      const { ended, stored } = await signIn({ held: [record('r5', 'c2')], gives: 'r1' });
      assert.deepEqual([ended, stored], [[], ['c1:r1', 'c2:r5']]);
    },
  };
  let failed = 0;
  await Promise.all(Object.entries(cases).map(async ([name, run]) => {
    try { await run(); console.log('ok   ' + name); } catch (e) { failed++; console.error(`FAIL ${name}\n${e.stack || e}`); }
  }));
  await browser.close();
  if (failed) { console.error(`${failed} failed`); process.exit(1); }
  console.log('replaced-signin: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
