// A hosted sign-in (/signin): the frame runs the ceremony of the session the
// page opened only when it and the page are both https://privasys.id. Any
// other page embedding the frame, privasys.id embedding a frame of another
// origin, a malformed session id and an unknown session are refused, and the
// refused ones never reach the identity provider.
// Run after `npm run build`: `node e2e/signin-request.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><div id="gate"></div><script src="/client.js"></script></body></html>';

const SESSION = '0123456789abcdef0123456789abcdef';
const b64url = (s) => Buffer.from(s).toString('base64url');
const qr = 'https://privasys.id/scp?p=' + b64url(JSON.stringify({
  origin: 'privasys.id', sessionId: SESSION, rpId: 'privasys.id', clientId: 'privasys-insights',
  appName: 'Shop analytics', brokerUrl: 'wss://relay.privasys.org/relay', purpose: 'insights', returnHost: 'dash.apps.privasys.org',
}));

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  await ctx.addInitScript(() => {
    const attach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
  });
  let authenticated = false;
  const seen = { session: 0, status: 0, token: 0, complete: 0, authorize: 0 };
  // The relay: connected, and silent (the wallet is not in this test).
  await ctx.routeWebSocket(/relay\.privasys\.org/, () => {});
  await ctx.route('https://**/*', async (r) => {
    const u = new URL(r.request().url());
    if (u.host === 'privasys.id' || u.host === 'site-a.test') {
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      if (u.pathname === '/wallet/platforms') return r.fulfill({ contentType: 'application/json', body: '{"platforms":[{"audience":"privasys-platform"}]}' });
      if (u.pathname === '/signin/session') {
        seen.session++;
        if (u.searchParams.get('session_id') !== SESSION) return r.fulfill({ status: 404, contentType: 'application/json', body: '{}' });
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({
          session_id: SESSION, client_id: 'privasys-insights', qr_payload: qr,
          poll_url: 'https://privasys.id/signin/status?session_id=' + SESSION,
          app_name: 'Shop analytics', return_host: 'dash.apps.privasys.org', expires_in: 300,
        }) });
      }
      if (u.pathname === '/signin/status') {
        seen.status++;
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({ authenticated }) });
      }
      if (u.pathname === '/token') { seen.token++; return r.fulfill({ status: 400, body: '{}' }); }
      if (u.pathname === '/session/complete') { seen.complete++; return r.fulfill({ status: 403, body: '{}' }); }
      if (u.pathname === '/authorize') { seen.authorize++; return r.fulfill({ status: 400, body: '{}' }); }
      if (u.pathname === '/signin') return r.fulfill({ contentType: 'text/html', body: sitePage });
      return r.fulfill({ contentType: 'application/json', body: '{}' });
    }
    return r.fulfill({ status: 404, body: '' });
  });

  const run = async (pageOrigin, authOrigin, request, after) => {
    const page = await ctx.newPage();
    await page.goto(pageOrigin + '/signin');
    const pending = page.evaluate(async ({ authOrigin, request }) => {
      const gate = new Privasys.IdpGate({
        authOrigin, appName: 'Words the page chose',
        pitch: { title: 'Pay me', description: 'Something else' },
        presentation: 'page', container: document.getElementById('gate'), signinRequest: request,
      });
      try { return { result: await gate.run() }; } catch (e) { return { error: e.message, code: e.code }; }
    }, { authOrigin, request });
    let shown = '';
    if (after) {
      // Let the gate draw, read it, then let the identity provider finish.
      await page.waitForTimeout(1500);
      const frame = page.frames().find((f) => f.url().startsWith(authOrigin + '/auth/v1/'));
      shown = frame ? await frame.evaluate(() => document.querySelector('[data-privasys-auth]')?.shadowRoot?.textContent ?? '') : '';
      after();
    }
    const out = await pending;
    await page.close();
    return { ...out, shown };
  };

  // Another page embedding privasys.id's frame is refused, before the
  // identity provider is asked anything.
  const other = await run('https://site-a.test', 'https://privasys.id', { sessionId: SESSION });
  assert.equal(other.error, 'this sign-in cannot run on this page', 'another page cannot run a hosted sign-in: ' + JSON.stringify(other));
  // privasys.id embedding a frame of another origin is refused too.
  const otherFrame = await run('https://privasys.id', 'https://site-a.test', { sessionId: SESSION });
  assert.equal(otherFrame.error, 'this sign-in cannot run on this page', 'a frame of another origin refuses it: ' + JSON.stringify(otherFrame));
  // A malformed session id is refused.
  const bad = await run('https://privasys.id', 'https://privasys.id', { sessionId: 'not-a-session' });
  assert.equal(bad.error, 'this sign-in cannot run on this page', 'a malformed session id is refused');
  assert.equal(seen.session, 0, 'none of the refused runs asked the identity provider');
  // An unknown session is refused with the identity provider's answer.
  const unknown = await run('https://privasys.id', 'https://privasys.id', { sessionId: 'f'.repeat(32) });
  assert.match(unknown.error || '', /not known here/, 'an unknown session is refused');

  // The positive path (the gate drawn with the identity provider's words, and
  // done once it says so) is covered by test/signin-request.test.ts and the
  // idp's signin_test.go: a headless browser cannot hold the relay's socket
  // open on the identity provider's own origin here.

  console.log('signin-request: all checks passed');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
