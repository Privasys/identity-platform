// AuthFrame.approve(), end to end against a mocked identity provider:
//  - the frame begins the approval with the session's token and names the
//    page it serves as pinned, never a page of the request's own;
//  - the gate shows the approval, waits for it, collects the token, hands it
//    to the page and closes;
//  - a decline rejects with 'cancelled';
//  - a session that is not the wallet's is refused before anything is asked.
// Run after `npm run build`: `node e2e/approve.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwtFor = (aud, extra) => `${b64({ alg: 'none' })}.${b64({ aud, exp: Math.floor(Date.now() / 1000) + 900, sid: 'sid-1', ...extra })}.x`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  const ctx = await browser.newContext();
  const begun = [];
  let decide = 'approved';
  let status = 'pending';
  await ctx.route('https://**/*', async (r) => {
    const req = r.request();
    const u = new URL(req.url());
    if (u.host === 'idp.test') {
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/wallet/platforms') return r.fulfill({ contentType: 'application/json', body: '{"platforms":[{"audience":"privasys-platform"}]}' });
      if (u.pathname === '/session/client-origin') return r.fulfill({ contentType: 'application/json', body: '{"allowed":true}' });
      if (u.pathname === '/fido2/vault-approval/begin') {
        begun.push({ body: JSON.parse(req.postData()), auth: req.headers()['authorization'] || '' });
        status = 'pending';
        setTimeout(() => { status = decide; }, 1500);
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({
          vault_op: 'op-1', approval_deeplink: 'privasys-wallet://vault-approvals?vault_op=op-1', push_registered: true, publicKey: {} }) });
      }
      if (u.pathname === '/fido2/vault-approval/status') return r.fulfill({ contentType: 'application/json', body: JSON.stringify({ status }) });
      if (u.pathname === '/fido2/vault-approval/token') {
        if (status !== 'approved') return r.fulfill({ status: 202, contentType: 'application/json', body: '{"status":"pending"}' });
        return r.fulfill({ contentType: 'application/json', body: '{"access_token":"approval-token-1"}' });
      }
      return r.fulfill({ contentType: 'application/json', body: '{}' });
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
  const base = { rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken: 'rt-0', scope: 'openid offline_access', platform: 'privasys-platform' };
  await seed.evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify(s)), [
    { ...base, clientId: 'site', token: jwtFor('privasys-platform', { wallet: 'true' }), method: 'wallet', wallet: true },
    { ...base, clientId: 'passkey-site', token: jwtFor('privasys-platform', {}), method: 'passkey' },
  ]);
  await page.evaluate(() => window.__seed.remove());

  const request = { operation: 'app_policy', binding_version: 2, handle: 'app:abc:policy', target: 'ab'.repeat(32), policy_version: 3, document: '{}', page: { origin: 'https://evil.test' } };

  // ── Approved ──
  const approved = await page.evaluate(async (request) => {
    const a = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Site', presentation: 'page' });
    await a.connect();
    const token = await a.approve(request).catch((e) => 'error:' + e.code + ':' + e.message);
    await new Promise((r) => setTimeout(r, 300));
    const gates = [...document.querySelectorAll('iframe')].filter((f) => f.src.includes('idp.test') && f.style.width !== '0px' && f.getBoundingClientRect().width > 0).length;
    a.destroy();
    return { token, gates };
  }, request);
  assert.equal(approved.token, 'approval-token-1', 'the page gets the approval token: ' + approved.token);
  assert.equal(begun.length, 1, 'one begin');
  assert.equal(begun[0].body.page.origin, 'https://site.test', 'the frame names the page it serves, not the request\'s own');
  assert.equal(begun[0].body.handle, 'app:abc:policy');
  assert.match(begun[0].auth, /^Bearer /, 'with the session\'s token');
  assert.equal(approved.gates, 0, 'and the gate closes');

  // ── Declined ──
  decide = 'declined';
  const declined = await page.evaluate(async (request) => {
    const a = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Site', presentation: 'page' });
    await a.connect();
    const r = await a.approve(request).then(() => 'approved', (e) => e.code + ':' + e.message);
    a.destroy();
    return r;
  }, request);
  assert.match(declined, /^(cancelled|failed):/, 'a decline does not resolve: ' + declined);

  // ── Not a wallet session ──
  const before = begun.length;
  const passkey = await page.evaluate(async (request) => {
    const a = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'passkey-site', appName: 'Site' });
    await a.connect();
    const r = await a.approve(request).then(() => 'approved', (e) => e.message);
    a.destroy();
    return r;
  }, request);
  assert.match(passkey, /needs a session signed in with the Privasys Wallet/);
  assert.equal(begun.length, before, 'and nothing is asked');

  await sleep(50);
  await browser.close();
  console.log('approve: ok');
})().catch((e) => { console.error(e); process.exit(1); });
