// The sign-in frame's own key, end to end in a browser against an identity
// provider that checks the proofs: the key is made once for all the frames of
// a site and cannot be exported; a request asked for a nonce is sent again
// once and not more; an approval is asked for with the SDK key its bootstrap
// then uses, after one renewal when the key is not recorded yet; a browser
// clock that is hours wrong changes nothing; a browser that keeps no key
// proves the one in memory only once an approval needs it; and an identity
// provider that knows no frame keys is still understood.
// Run after `npm run build`: `node e2e/frame-key.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { createECDH, createHash, createPublicKey, randomBytes, verify } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' };

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const hash = (b) => createHash('sha256').update(b).digest('base64url');
const jwt = (n, exp = 900) => `${b64({ alg: 'none' })}.${b64({ aud: 'privasys-platform', sid: 'sid-1', exp: Math.floor(Date.now() / 1000) + exp, n })}.x`;

const encPub = createECDH('prime256v1').generateKeys();
const voucher = Buffer.concat([Buffer.from([0xaa]), ...[...Array(10).keys()].map((k) =>
  k === 6 ? Buffer.concat([Buffer.from([k, 0x58, 65]), encPub]) : Buffer.from([k, 0]))]).toString('base64url');

/** One browser and one identity provider. `mode` is off, record or tie. */
async function scene(browser, { mode = 'tie', refresh = 'rt-0', init, initFrame, nonces = true } = {}) {
  const s = { mode, posts: [], uses: 0, gets: 0, grants: 0, bootstraps: [], recorded: new Set(), tiedTo: null, refresh, nonces, bad: [] };
  const ctx = await browser.newContext();
  let nonce = randomBytes(8).toString('hex');
  const checked = (req, bound) => {
    const proof = req.headers()['dpop'];
    if (!proof) return { none: true };
    const [h, c, sig] = proof.split('.');
    const head = JSON.parse(Buffer.from(h, 'base64url')); const claims = JSON.parse(Buffer.from(c, 'base64url'));
    const ok = head.typ === 'dpop+jwt' && head.alg === 'ES256' && !head.jwk.d
      && verify('sha256', Buffer.from(`${h}.${c}`), { key: createPublicKey({ key: head.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'base64url'))
      && claims.htm === 'POST' && claims.htu === req.url() && claims.ath === bound.ath && claims.spk === bound.spk;
    if (!ok) { s.bad.push(claims); return { error: 'invalid_dpop_proof' }; }
    if (claims.nonce !== nonce || !s.nonces) return { error: 'use_dpop_nonce' };
    return { jkt: hash(JSON.stringify({ crv: 'P-256', kty: 'EC', x: head.jwk.x, y: head.jwk.y })) };
  };
  await ctx.route('https://**/*', async (r) => {
    const req = r.request(); const u = new URL(req.url());
    const json = (status, body, headers = {}) => r.fulfill({ status, headers: { ...CORS, ...headers }, contentType: 'application/json', body: JSON.stringify(body) });
    if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
    if (u.host === 'idp.test') {
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/session/client-origin') return json(200, { allowed: true });
      if (u.pathname === '/wallet/platforms') return json(200, { platforms: [{ audience: 'privasys-platform' }] });
      if (u.pathname === '/token') {
        const p = s.mode === 'off' ? { none: true } : checked(req, {});
        s.posts.push({ path: '/token', proof: !!req.headers()['dpop'], error: p.error });
        if (p.error) return json(400, { error: p.error }, { 'DPoP-Nonce': nonce });
        const form = new URLSearchParams(req.postData());
        if (form.get('refresh_token') !== s.refresh) return json(400, { error: 'invalid_grant' });
        if (s.mode === 'tie' && s.tiedTo && s.tiedTo !== p.jkt) return json(400, { error: 'invalid_grant', reason: 'frame_key' });
        s.grants++;
        s.refresh = `rt-${s.grants}`;
        if (p.jkt) { s.recorded.add(p.jkt); s.tiedTo ??= p.jkt; }
        return json(200, { access_token: jwt(s.grants, s.exp), refresh_token: s.refresh, expires_in: 900 }, p.jkt ? { 'DPoP-Nonce': nonce } : {});
      }
      if (u.pathname === '/sessions/sid-1/encauth/use') {
        s.uses++;
        if (s.mode === 'absent') return r.fulfill({ status: 404, contentType: 'text/plain', body: '404 page not found' });
        const body = JSON.parse(req.postData());
        const p = checked(req, { ath: hash(req.headers()['authorization'].slice(7)), spk: hash(Buffer.from(body.sdk_pub, 'base64url')) });
        s.posts.push({ path: 'use', error: p.error });
        if (p.error || p.none) return json(401, { error: p.error || 'invalid_dpop_proof' }, p.error === 'use_dpop_nonce' ? { 'DPoP-Nonce': nonce } : {});
        if (!s.recorded.has(p.jkt)) {
          if (body.host === 'c.test') while (!s.recorded.size && s.mode !== 'off') await new Promise((ok) => setTimeout(ok, 50));
          if (body.host === 'c.test') await new Promise((ok) => setTimeout(ok, 500));
          return json(403, { error: 'frame_key_unknown' }, { 'DPoP-Nonce': nonce });
        }
        if (body.host === 'none.test') return json(404, { error: 'encauth not found' });
        return json(200, { v: 1, payload: voucher, hw_sig: 'h', idp_sig: 'i', bind: `for ${body.sdk_pub}` });
      }
      if (u.pathname === '/sessions/sid-1/encauth') {
        s.gets++;
        if (s.mode === 'down') return json(502, {});
        return json(200, { v: 1, payload: voucher, hw_sig: 'h', idp_sig: 'i' });
      }
      return json(200, {});
    }
    if (u.pathname === '/__privasys/session-bootstrap') {
      const b = JSON.parse(req.postData());
      s.bootstraps.push(b);
      return json(200, { session_id: randomBytes(16).toString('base64url'), enc_pub: encPub.toString('base64url'), sub: 'u' });
    }
    if (u.host === 'site.test') return r.fulfill(u.pathname === '/client.js'
      ? { contentType: 'text/javascript', body: clientBundle } : { contentType: 'text/html', body: sitePage });
    return r.fulfill({ status: 404, headers: CORS, body: '' });
  });
  if (init) await ctx.addInitScript(init);
  s.newNonce = () => { nonce = randomBytes(8).toString('hex'); };
  s.ctx = ctx;
  s.page = async (initPage) => {
    const page = await ctx.newPage();
    if (initPage) await page.addInitScript(initPage);
    await page.goto('https://site.test/');
    return page;
  };
  const page = await s.page();
  s.inFrame = async (p, fn, arg) => {
    await p.evaluate(() => new Promise((resolve) => {
      const f = document.createElement('iframe');
      f.src = 'https://idp.test/auth/v1/?x'; f.onload = resolve; document.body.append(f); window.__x = f;
    }));
    const out = await p.frames().find((f) => f.url().endsWith('?x')).evaluate(fn, arg);
    await p.evaluate(() => window.__x.remove());
    return out;
  };
  await s.inFrame(page, (v) => localStorage.setItem('privasys_sessions', JSON.stringify(v)), [{
    token: jwt(0), rpId: 'privasys.id', authenticatedAt: Date.now(), clientId: 'c1', refreshToken: refresh,
    scope: 'openid offline_access', platform: 'privasys-platform', method: 'wallet', wallet: true }]);
  s.first = page;
  s.connect = (p) => p.evaluate(async () => {
    window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: 'app' });
    return !!(await window.auth.connect());
  });
  s.open = (p, hosts) => p.evaluate((hs) => Promise.all(hs.map((h) =>
    window.auth.app(h, { silent: true }).then((c) => c.transport, (e) => e.message))), hosts);
  return s;
}

const usedWithItsKey = (s) => {
  for (const b of s.bootstraps) assert.equal(b.encauth.bind, `for ${b.sdk_pub}`, 'the approval is for the key the bootstrap sends');
  assert.equal(new Set(s.bootstraps.map((b) => b.sdk_pub)).size, s.bootstraps.length, 'each bootstrap has its own key');
};

(async () => {
  const browser = await chromium.launch();

  // A sign-in from before frame keys: one renewal records the key, for all
  // the hosts that ask together.
  {
    const s = await scene(browser);
    assert.ok(await s.connect(s.first));
    assert.deepEqual(await s.open(s.first, ['a.test', 'b.test', 'c.test']), ['sealed', 'sealed', 'sealed']);
    assert.equal(s.grants, 1, 'one renewal');
    assert.equal(s.gets, 0, 'the old route is not used');
    assert.equal(s.bootstraps.length, 3);
    usedWithItsKey(s);
    assert.deepEqual(s.bad, [], 'every proof is for its own request');
    assert.deepEqual(await s.open(s.first, ['none.test']).then(([m]) => /^approval-required/.test(m)), true, 'no approval is said as such');

    // Another tab of the site has the same key, and the nonce it lacks costs
    // one more request.
    const tab = await s.page();
    await s.connect(tab);
    const before = s.posts.length;
    s.newNonce();
    assert.deepEqual(await s.open(tab, ['d.test']), ['sealed']);
    assert.deepEqual(s.posts.slice(before).map((p) => p.error), ['use_dpop_nonce', undefined]);
    await tab.evaluate(() => window.auth.renew());
    assert.equal(s.recorded.size, 1, 'one key for both tabs');
    usedWithItsKey(s);

    // The key itself.
    const kept = await s.inFrame(s.first, () => new Promise((resolve) => {
      const o = indexedDB.open('privasys_frame_key');
      o.onsuccess = () => {
        const g = o.result.transaction('keys').objectStore('keys').getAll();
        g.onsuccess = () => resolve(g.result.map((p) => [p.privateKey.extractable, p.privateKey.usages.join()]));
      };
    }));
    assert.deepEqual(kept, [[false, 'sign']], 'one key, which cannot be exported');

    // A browser that lost the key and kept the session signs in again.
    await s.inFrame(s.first, () => new Promise((resolve) => { const d = indexedDB.deleteDatabase('privasys_frame_key'); d.onsuccess = resolve; }));
    const later = await s.page();
    await s.connect(later);
    const lost = await later.evaluate(() => window.auth.renew().then(() => 'renewed', () => 'signed out'));
    assert.equal(lost, 'signed out');
    await s.ctx.close();
  }

  // Frames that start together agree on one key.
  {
    const s = await scene(browser, { mode: 'record' });
    const tabs = [s.first, await s.page(), await s.page(), await s.page()];
    await Promise.all(tabs.map((p) => s.connect(p)));
    await Promise.all(tabs.map((p) => s.open(p, ['a.test'])));
    assert.equal(s.recorded.size, 1, 'one key for four tabs');
    usedWithItsKey(s);
    await s.ctx.close();
  }

  // A nonce that is never current: once more, and not more; the session stays.
  {
    const s = await scene(browser, { nonces: false });
    await s.connect(s.first);
    const out = await s.first.evaluate(() => Promise.race([
      window.auth.renew().then(() => 'answered', () => 'refused'), new Promise((r) => setTimeout(() => r('waiting'), 2_000))]));
    assert.equal(s.posts.filter((p) => p.path === '/token').length, 2, 'two requests, not more: ' + out);
    assert.equal(s.grants, 0);
    assert.ok(await s.inFrame(s.first, () => JSON.parse(localStorage.getItem('privasys_sessions')).length === 1), 'the session stands');
    await s.ctx.close();
  }

  // A clock that is five hours slow.
  {
    const s = await scene(browser, { init: '{ const now = Date.now; Date.now = () => now() - 5 * 3600e3; }' });
    await s.connect(s.first);
    assert.deepEqual(await s.open(s.first, ['a.test']), ['sealed']);
    usedWithItsKey(s);
    await s.ctx.close();
  }

  // A browser that keeps no key: a renewal proves nothing, so a reload keeps
  // the session. An approval needs the key, which this page then has.
  {
    const s = await scene(browser, { init: 'IDBObjectStore.prototype.put = () => { throw new DOMException("no", "DataCloneError"); };' });
    await s.connect(s.first);
    await s.first.evaluate(() => window.auth.renew());
    assert.deepEqual(s.posts, [{ path: '/token', proof: false, error: undefined }]);
    await s.first.reload();
    assert.ok(await s.connect(s.first));
    assert.deepEqual(await s.open(s.first, ['a.test']), ['sealed']);
    assert.equal(s.gets, 0);
    usedWithItsKey(s);
    await s.first.evaluate(() => window.auth.renew());
    assert.equal(s.grants, 3, 'and the page goes on renewing with it');
    await s.ctx.close();
  }

  // IndexedDB fails in one tab of a sign-in that has its key: once, or for as
  // long as the tab lives. Nobody is signed out.
  {
    const s = await scene(browser);
    const renew = (p) => p.evaluate(() => window.auth.renew().then(() => 'renewed', (e) => e.message));
    const stored = () => s.inFrame(s.first, () => JSON.parse(localStorage.getItem('privasys_sessions')).length);
    await s.connect(s.first);
    assert.equal(await renew(s.first), 'renewed');
    const once = await s.page('{ const open = IDBFactory.prototype.open; let n = 0; IDBFactory.prototype.open = function (...a) { if (!n++) throw new Error("once"); return open.apply(this, a); }; }');
    await s.connect(once);
    const before = s.posts.length;
    assert.equal(await renew(once), 'renewed');
    assert.deepEqual(s.posts.slice(before).map((p) => p.proof), [false, true, true], 'the key is read again: refused, the nonce, granted');

    // The sign-in's token has run out when the next tabs open.
    s.exp = -60;
    await renew(s.first);
    const never = 'IDBFactory.prototype.open = () => { throw new Error("never"); };';
    const late = await s.page(never);
    const told = await late.evaluate(() => new Promise((resolve) => {
      addEventListener('message', (e) => { if (e.data.type === 'privasys:session') resolve(e.data.session); });
      new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: 'app' }).connect().catch(() => undefined);
    }));
    assert.equal(told, null, 'a tab with no key and an expired token is offered a sign-in');
    await late.close();
    assert.equal(await stored(), 1, 'and the session stands');
    s.exp = 900;
    await s.first.reload();
    assert.ok(await s.connect(s.first), 'for the tab that has the key');
    assert.equal(await renew(s.first), 'renewed');
    const tab = await s.page(never);
    assert.ok(await s.connect(tab));
    assert.match(await renew(tab), /renewal failed/, 'a renewal it cannot make is a failure');
    assert.equal(await stored(), 1);
    assert.equal(s.recorded.size, 1);
    await s.ctx.close();
  }

  // Identity providers that know no frame keys: not at all, or not yet.
  for (const mode of ['absent', 'off']) {
    const s = await scene(browser, { mode });
    await s.connect(s.first);
    assert.deepEqual(await s.open(s.first, ['a.test', 'b.test']), ['sealed', 'sealed'], mode);
    assert.deepEqual(await s.open(s.first, ['c.test']), ['sealed'], mode);
    assert.equal(s.gets, 3, 'the approval is read as before');
    assert.equal(s.grants, mode === 'off' ? 1 : 0, 'at most one renewal for it');
    await s.ctx.close();
  }

  await browser.close();
  console.log('frame-key: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
