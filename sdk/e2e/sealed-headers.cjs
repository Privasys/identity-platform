// app(host, { requireSealedHeaders: true }), end to end: a site, the real
// frame, and enclave apps behind a gateway that can take the version 2 offer
// out of their answers. Nothing of the page's may leave in the clear, and the
// page is told by a SealedHeadersError.
// $OLD_CLIENT and $OLD_FRAME (files) run it with a released client or frame:
// an old client works as before on the new frame, and a new client refuses to
// trust an old frame.
// Run after `npm run build`: `node e2e/sealed-headers.cjs`.
const fs = require('fs');
const path = require('path');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');
const esbuild = require(process.cwd() + '/node_modules/esbuild');

fs.mkdirSync('.test', { recursive: true });
esbuild.buildSync({ entryPoints: ['test/enclave.ts'], bundle: true, platform: 'node', format: 'cjs', outfile: '.test/enclave.cjs', logLevel: 'warning' });
const { Enclave } = require(path.resolve('.test/enclave.cjs'));

const NEW_FRAME = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const CLIENT = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const altered = (from, to) => {
  assert.match(NEW_FRAME, from, 'the frame bundle has ' + from);
  return NEW_FRAME.replace(from, to);
};
const FRAMES = {
  now: NEW_FRAME,
  'protocol 2': process.env.OLD_FRAME ? fs.readFileSync(process.env.OLD_FRAME, 'utf8') : altered(/protocol:3,minClient/, 'protocol:2,minClient'),
  'no protocol': altered(/protocol:3,minClient:1/, 'x:0'),
  unconfirmed: altered(/sealedHeaders:/g, 'ignored:'),
};
const framePage = '<!doctype html><html><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*, authorization', 'access-control-allow-methods': '*', 'access-control-expose-headers': '*' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = `${b64({ alg: 'none' })}.${b64({ sub: 'u', sid: 'sid-1', aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const NOT_OFFERED = { name: 'SealedHeadersError', reason: 'not-offered' };

(async () => {
  const browser = await chromium.launch();
  const failures = [];
  const scenario = async (name, run, opts = {}) => {
    const ctx = await browser.newContext();
    const enclave = new Enclave((r) => ({ status: 200, body: r.target }));
    const net = { sockets: [], notified: 0, encauth: 0, console: [] };
    try {
      await ctx.addInitScript(() => {
        const attach = Element.prototype.attachShadow;
        Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
      });
      await ctx.routeWebSocket(/example\.test/, (ws) => { net.sockets.push(ws.url()); });
      await ctx.route('https://**/*', async (r) => {
        const req = r.request();
        const u = new URL(req.url());
        const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: CORS, body: JSON.stringify(o) });
        if (req.method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
        if (u.host === enclave.host) {
          const h = req.headers();
          const keep = Object.fromEntries(Object.entries(h).filter(([k]) => /^(authorization|content-type|x-)/.test(k)));
          const a = await enclave.fetch(req.url(), { method: req.method(), headers: keep, body: req.postDataBuffer() ?? undefined });
          return r.fulfill({ status: a.status, headers: { ...CORS, ...Object.fromEntries(a.headers) }, body: Buffer.from(await a.arrayBuffer()) });
        }
        if (u.host === 'broker.test') { net.notified++; enclave.reject = null; enclave.approve(net.notified); return json({}); }
        if (u.host === 'site.test') return r.fulfill(u.pathname === '/client.js'
          ? { contentType: 'text/javascript', body: opts.client ?? CLIENT } : { contentType: 'text/html', body: sitePage });
        if (u.host !== 'idp.test') return json({}, 404);
        if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
        if (u.pathname.endsWith('.js')) return r.fulfill({ contentType: 'text/javascript', body: FRAMES[opts.frame ?? 'now'] });
        if (u.pathname === '/wallet/platforms') return json({ platforms: [{ audience: 'privasys-platform' }] });
        if (u.pathname === '/session/client-origin') return json({ allowed: true });
        if (u.pathname.endsWith('/encauth/use')) { net.encauth++; return json(enclave.voucher); }
        return json({});
      });
      const page = await ctx.newPage();
      page.on('console', (m) => net.console.push(m.text()));
      await page.goto('https://site.test/');
      await page.evaluate(() => new Promise((resolve) => {
        const f = document.createElement('iframe'); f.src = 'https://idp.test/auth/v1/?seed'; f.onload = () => resolve(); document.body.append(f); window.__seed = f;
      }));
      const method = opts.method ?? 'wallet';
      await page.frames().find((f) => f.url().endsWith('?seed')).evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify([s])), {
        token: jwt, authenticatedAt: Date.now(), rpId: 'privasys.id', refreshToken: 'rt', scope: 'openid offline_access', platform: 'privasys-platform',
        clientId: 'site', method, ...(method === 'wallet' ? { wallet: true, pushToken: 'ExponentPushToken[x]', brokerUrl: 'wss://broker.test/relay' } : {}),
      });
      await page.evaluate(async () => {
        window.__seed.remove();
        window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'App' });
        await window.auth.connect();
        window.err = (p) => p.then((v) => v && v.host ? 'opened' : v, (e) => (e instanceof (Privasys.SealedHeadersError || class {}) ? { name: e.name, reason: e.reason } : e.message));
        window.need = { requireSealedHeaders: true };
        window.secret = { headers: { 'X-App-Auth': 'secret' } };
        window.shadowText = () => [...document.querySelectorAll('*')].map((el) => el.shadowRoot?.textContent || '').join('');
      });
      await run({ page, enclave, net, host: enclave.host });
      const clear = JSON.stringify([enclave.outer.map((o) => [o.url, o.headers]), net.sockets]);
      if (!opts.v1) assert.doesNotMatch(clear, /secret/i, 'nothing of the caller\'s crossed the gateway: ' + clear);
      console.log('ok   ' + name);
    } catch (e) {
      failures.push(name);
      console.error('FAIL ' + name + '\n' + (e.stack || e));
    } finally {
      await ctx.close();
    }
  };
  const all = [];
  const names = [];
  const add = (...a) => { names.push(a[0]); all.push(() => scenario(...a)); };

  if (process.env.OLD_CLIENT) {
    const client = fs.readFileSync(process.env.OLD_CLIENT, 'utf8');
    for (const offer of [[1, 2], undefined]) add(`a released client works as before (wire ${offer})`, async ({ page, enclave, host }) => {
      enclave.offer = offer;
      const got = await page.evaluate(async (h) => {
        const ch = await window.auth.app(h);
        const r = await ch.request('POST', '/x', {});
        return [r.status, new TextDecoder().decode(r.body)];
      }, host);
      assert.deepEqual(got, [200, '/x']);
    }, { client });
  }

  add('offered: request, stream and socket are sealed, after a rebind too', async ({ page, enclave, net, host }) => {
    const got = await page.evaluate(async (h) => {
      const ch = await window.auth.app(h, window.need);
      const a = await ch.request('POST', '/a?q=secret', {}, window.secret);
      const s = await ch.stream('POST', '/s?q=secret', {}, window.secret);
      await s.body.cancel();
      const ws = await ch.openWebSocket('/ws?q=secret');
      ws.ready.catch(() => undefined);
      return [a.status, s.status, ch.state];
    }, host);
    assert.deepEqual(got, [200, 200, 'ok']);
    enclave.forget = true;
    assert.equal(await page.evaluate(async (h) => (await (await window.auth.app(h)).request('POST', '/b', {}, window.secret)).status, host), 200);
    assert.equal(enclave.bootstraps, 2);
    await page.waitForTimeout(100);
    assert.deepEqual(net.sockets, [`wss://${host}/ws`]);
    assert.equal(enclave.inner[0].headers['x-app-auth'], 'secret', 'the app gets them');
  });

  add('not offered: app() refuses, and asks the wallet for nothing', async ({ page, enclave, net, host }) => {
    enclave.offer = undefined;
    const got = await page.evaluate(async (h) => [
      await window.err(window.auth.app(h, window.need)),
      await window.err(window.auth.app(h, { ...window.need, silent: true })),
      await window.err(window.auth.app(h)),
      await window.err(window.auth.reconnect(h)),
      window.shadowText(),
    ], host);
    assert.deepEqual(got.slice(0, 4), [NOT_OFFERED, NOT_OFFERED, NOT_OFFERED, NOT_OFFERED], 'later calls too, without the option');
    assert.doesNotMatch(got[4], /approve/i);
    assert.deepEqual([enclave.outer.length, net.notified], [0, 0]);
    enclave.offer = [1, 2];
    assert.equal(await page.evaluate((h) => window.err(window.auth.app(h)), host), 'opened', 'and it opens once they are offered');
  });

  for (const send of ['request', 'stream']) add(`taken away at a rebind: ${send}() is not sent again, and the channel ends`, async ({ page, enclave, net, host }) => {
    const got = await page.evaluate(async ([h]) => {
      const ch = window.ch = await window.auth.app(h, window.need);
      window.states = [];
      ch.onState((s) => window.states.push(s));
      return (await ch.request('GET', '/first')).status;
    }, [host]);
    assert.equal(got, 200);
    enclave.offer = undefined;
    enclave.forget = true;
    const after = await page.evaluate(async (how) => {
      const sent = await window.err(window.ch[how]('POST', '/x', {}, window.secret));
      const next = await window.err(window.ch.request('POST', '/y', {}, window.secret));
      await new Promise((r) => setTimeout(r, 500));
      return { sent, next, ended: window.ch.ended, states: window.states, screens: window.shadowText() };
    }, send);
    assert.deepEqual(after.sent, NOT_OFFERED);
    assert.match(String(after.next.reason ?? after.next), /closed; call app\(\) again/);
    assert.deepEqual(after.ended, { needs: 'none', reason: 'headers-not-sealed' });
    assert.equal(after.states.at(-1), 'signed-out');
    if (process.env.SHOW) console.log(JSON.stringify(after.screens));
    assert.doesNotMatch(after.screens, /approv|reconnect/i, 'no wallet approval is offered for it');
    assert.deepEqual([enclave.outer.length, enclave.inner.length, net.notified], [2, 1, 0], 'the first copy only, sealed');
    assert.deepEqual(await page.evaluate((h) => window.err(window.auth.app(h)), host), NOT_OFFERED);
    enclave.offer = [1, 2];
    assert.equal(await page.evaluate(async (h) => (await (await window.auth.app(h)).request('POST', '/z', {}, window.secret)).status, host), 200, 'a later app() starts afresh');
  });

  add('an open version 1 session and its socket are dropped, not reused', async ({ page, enclave, net, host }) => {
    enclave.offer = undefined;
    const got = await page.evaluate(async (h) => {
      const ch = window.ch = await window.auth.app(h);
      const first = (await ch.request('POST', '/first', {})).status;
      const ws = await ch.openWebSocket('/ws');
      ws.ready.catch(() => undefined);
      const closed = new Promise((r) => { ws.onClose((c) => r(c.code)); setTimeout(() => r('still open'), 3000); });
      await new Promise((r) => setTimeout(r, 200));
      const again = window.err(window.auth.app(h, window.need));
      const racing = window.err(ch.request('POST', '/x', {}, window.secret));
      return { first, again: await again, racing: await racing, held: await window.err(ch.request('POST', '/x', {}, window.secret)), closed: await closed };
    }, host);
    assert.deepEqual(got.again, NOT_OFFERED);
    assert.equal(got.first, 200);
    assert.notEqual(got.racing, 200);
    assert.notEqual(got.closed, 'still open');
    assert.deepEqual(got.held, NOT_OFFERED, 'the channel object the page already held');
    assert.equal(enclave.outer.length, 1);
    assert.equal(net.sockets.length, 1);
    enclave.offer = [1, 2];
    assert.equal(await page.evaluate(async (h) => { const c = await window.auth.app(h); return c === window.ch && (await c.request('POST', '/y', {}, window.secret)).status; }, host), 200);
  });

  add('required while an app() without it is under way', async ({ page, enclave, host }) => {
    enclave.offer = undefined;
    enclave.onBootstrap = () => new Promise((r) => setTimeout(r, 400));
    const got = await page.evaluate(async (h) => {
      const a = window.err(window.auth.app(h));
      await new Promise((r) => setTimeout(r, 150));
      return [await window.err(window.auth.app(h, window.need)), await a];
    }, host);
    assert.deepEqual(got[0], NOT_OFFERED);
    assert.equal(enclave.outer.length, 0);
  });

  add('a refused approval still asks the wallet, then opens', async ({ page, enclave, net, host }) => {
    enclave.reject = 'workload-changed';
    const got = await page.evaluate(async (h) => {
      const why = [];
      const ch = await window.auth.app(h, { ...window.need, onApproval: (r) => why.push(r) });
      return [why, (await ch.request('POST', '/x', {}, window.secret)).status];
    }, host);
    assert.deepEqual(got, [['workload-changed'], 200]);
    assert.equal(net.notified, 1);
  });

  for (const frame of ['protocol 2', 'no protocol', 'unconfirmed']) add(`a frame that cannot be trusted with it is refused: ${frame}`, async ({ page, enclave, net, host }) => {
    assert.deepEqual(await page.evaluate((h) => window.err(window.auth.app(h, window.need)), host), { name: 'SealedHeadersError', reason: 'frame' });
    assert.equal(enclave.outer.length, 0);
    if (frame !== 'unconfirmed') assert.deepEqual([net.encauth, enclave.bootstraps], [0, 0], 'before anything was asked');
  }, { frame });

  add('a passkey session is refused, and stays so', async ({ page, enclave, host }) => {
    const got = await page.evaluate(async (h) => [
      await window.err(window.auth.app(h, { ...window.need, audience: 'app:x' })),
      await window.err(window.auth.app(h, { audience: 'app:x' })),
    ], host);
    const direct = { name: 'SealedHeadersError', reason: 'direct' };
    assert.deepEqual(got, [direct, direct]);
    assert.equal(enclave.outer.length, 0);
  }, { method: 'passkey' });

  add('a wallet session asked for a direct channel is refused', async ({ page, enclave, host }) => {
    assert.deepEqual(await page.evaluate((h) => window.err(window.auth.app(h, { ...window.need, transport: 'direct', audience: 'app:x' })), host),
      { name: 'SealedHeadersError', reason: 'direct' });
    assert.equal(enclave.outer.length, 0);
  });

  add('without the option, a version 1 host works as before', async ({ page, enclave, host }) => {
    enclave.offer = undefined;
    const got = await page.evaluate(async (h) => {
      const ch = await window.auth.app(h);
      const r = await ch.request('POST', '/x', { a: 1 }, window.secret);
      return [r.status, new TextDecoder().decode(r.body), ch.state];
    }, host);
    assert.deepEqual(got, [200, '/x', 'ok']);
    assert.equal(enclave.inner[0].body, '{"a":1}');
  }, { v1: true });

  const queue = process.env.ONLY ? all.filter((_, i) => names[i].includes(process.env.ONLY)) : [...all];
  await Promise.all(Array.from({ length: 5 }, async () => { for (let job; (job = queue.shift());) await job(); }));
  await browser.close();
  if (failures.length) { console.error(`${failures.length} of ${all.length} failed`); process.exit(1); }
  console.log(`sealed headers: ${all.length} cases passed`);
})().catch((e) => { console.error(e); process.exit(1); });
