// A sealed session never outlives the sign-in that made it. The persistent
// frame stays mounted across a sign-out; the next person's app() to the same
// host must open a sealed session of its own, from its own approval.
//  - sign in (sid-a), open a sealed channel to enc.test;
//  - sign out: the channel is signed out;
//  - sign in again as another person (sid-b) on the same AuthFrame, and call
//    app('enc.test') again: the page's channel for the host recovers (the
//    same object, as app() always gives) through a new handshake from
//    sid-b's approval; nothing of sid-a's sealed session is resumed.
// Run after `npm run build`: `node e2e/sealed-signout.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { createECDH, randomBytes } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwtFor = (sid, sub) => `${b64({ alg: 'none' })}.${b64({ aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 900, sid, sub })}.x`;
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'authorization, content-type',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
};
// Each refresh token belongs to one person's sign-in.
const PEOPLE = { 'rt-a': { sid: 'sid-a', sub: 'person-a' }, 'rt-b': { sid: 'sid-b', sub: 'person-b' } };

(async () => {
  // The enclave accepts any approval: the voucher (CBOR, enc_pub at key 6)
  // and the bootstrap name the same key.
  const encPub = createECDH('prime256v1').generateKeys();
  const voucherPayload = Buffer.concat([Buffer.from([0xaa]), ...[...Array(10).keys()].map((k) =>
    k === 6 ? Buffer.concat([Buffer.from([k, 0x58, 65]), encPub]) : Buffer.from([k, 0]))]).toString('base64url');
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const encauth = [];
  const bootstraps = [];
  await ctx.route('https://**/*', async (r) => {
    const req = r.request();
    const u = new URL(req.url());
    if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
    if (u.host === 'idp.test') {
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/wallet/platforms') return r.fulfill({ contentType: 'application/json', body: '{"platforms":[{"audience":"privasys-platform"}]}' });
      if (u.pathname === '/session/client-origin') return r.fulfill({ contentType: 'application/json', body: '{"allowed":true}' });
      if (u.pathname === '/token') {
        const rt = new URLSearchParams(req.postData() || '').get('refresh_token') || '';
        const p = PEOPLE[rt.replace(/-\d+$/, '')];
        if (!p) return r.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"invalid_grant"}' });
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({
          access_token: jwtFor(p.sid, p.sub), refresh_token: `${rt.replace(/-\d+$/, '')}-${Date.now()}`, token_type: 'Bearer', expires_in: 900 }) });
      }
      const m = /^\/sessions\/([^/]+)\/encauth\/use$/.exec(u.pathname);
      if (m) {
        encauth.push({ sid: m[1], host: JSON.parse(req.postData()).host });
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({ v: 1, payload: voucherPayload, hw_sig: '', idp_sig: '' }) });
      }
      return r.fulfill({ contentType: 'application/json', body: '{}' });
    }
    if (u.pathname === '/__privasys/session-bootstrap') {
      bootstraps.push(u.host);
      return r.fulfill({ headers: CORS, contentType: 'application/json', body: JSON.stringify({
        session_id: randomBytes(16).toString('base64url'), enc_pub: encPub.toString('base64url'), sub: 'u' }) });
    }
    if (u.host === 'site-a.test') {
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      return r.fulfill({ contentType: 'text/html', body: sitePage });
    }
    return r.fulfill({ status: 404, body: '' });
  });

  const page = await ctx.newPage();
  await page.goto('https://site-a.test/');
  // Puts one person's wallet sign-in in the frame's storage, as a sign-in
  // through the gate would have left it.
  // inPersistent writes from the AuthFrame's own persistent frame, which gets
  // no storage event for its own write: only the sign-in check can then tell
  // the new sign-in from the old.
  const record = (rt) => [{
    rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken: rt, scope: 'openid offline_access', platform: 'privasys-platform',
    clientId: 'wallet-site', token: jwtFor(PEOPLE[rt].sid, PEOPLE[rt].sub), method: 'wallet', wallet: true,
    pushToken: 'ExponentPushToken[x]', brokerUrl: 'wss://broker.test/relay',
  }];
  const seedInPersistent = async (rt) => {
    const frames = page.frames().filter((f) => f.url().startsWith('https://idp.test/auth/v1/'));
    assert.equal(frames.length, 1, 'one persistent frame: ' + frames.map((f) => f.url()));
    await frames[0].evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify(s)), record(rt));
  };
  const seed = async (rt) => {
    await page.evaluate(() => new Promise((resolve) => {
      const f = document.createElement('iframe');
      f.src = 'https://idp.test/auth/v1/?seed';
      f.onload = () => resolve();
      document.body.append(f);
      window.__seed = f;
    }));
    const frame = page.frames().find((f) => f.url() === 'https://idp.test/auth/v1/?seed');
    await frame.evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify(s)), record(rt));
    await page.evaluate(() => window.__seed.remove());
  };

  await seed('rt-a');
  const first = await page.evaluate(async () => {
    const auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'wallet-site', appName: 'Wallet Site' });
    window.auth = auth;
    await auth.connect();
    const ch = await auth.app('enc.test');
    window.first = ch;
    const states = [];
    ch.onState((s) => states.push(s));
    window.firstStates = states;
    return { transport: ch.transport, state: ch.state };
  });
  assert.deepEqual(first, { transport: 'sealed', state: 'ok' }, 'the first person reaches the app sealed: ' + JSON.stringify(first));
  assert.deepEqual(encauth, [{ sid: 'sid-a', host: 'enc.test' }], 'from the first sign-in\'s approval');
  assert.equal(bootstraps.length, 1, 'one handshake');

  await page.evaluate(() => window.auth.signOut());
  const after = await page.evaluate(async () => ({
    state: window.first.state, states: window.firstStates,
    request: await window.first.request('GET', '/me').then(() => 'answered', () => 'refused'),
  }));
  assert.equal(after.state, 'signed-out', 'signing out closes the sealed channel');
  assert.deepEqual(after.states, ['signed-out']);
  assert.equal(after.request, 'refused', 'and a request on it is refused while signed out');
  assert.equal(bootstraps.length, 1, 'with no handshake');

  await seedInPersistent('rt-b');
  const second = await page.evaluate(async () => {
    await window.auth.connect();
    const ch = await window.auth.app('enc.test');
    return { transport: ch.transport, state: ch.state };
  });
  assert.deepEqual(second, { transport: 'sealed', state: 'ok' }, 'the next person reaches the app sealed: ' + JSON.stringify(second));
  assert.deepEqual(encauth.map((e) => e.sid), ['sid-a', 'sid-b'], 'the approval is fetched for the new sign-in only: ' + JSON.stringify(encauth));
  assert.equal(bootstraps.length, 2, 'and a new handshake is made, not the previous one resumed');

  console.log('sealed-signout: all checks passed');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
