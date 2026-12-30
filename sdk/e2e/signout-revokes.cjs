// A sign-out ends the sign-in's refresh token at the identity provider, and
// no token of it is left alive when a renewal is in flight, here or in
// another tab, whichever of the two the identity provider sees first. The
// page never waits for it, and the call goes to the frame's own origin only.
// Run after `npm run build`: `node e2e/signout-revokes.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync(process.env.OLD_CLIENT || 'dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (n) => `${b64({ alg: 'none' })}.${b64({ sub: 'u', sid: 'sid-1', n, aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const record = (refreshToken, extra = {}) => ({ token: jwt(refreshToken), rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken, scope: 'openid offline_access',
  platform: 'privasys-platform', clientId: 'site', method: 'wallet', wallet: true, pushToken: 'ExponentPushToken[x]', brokerUrl: 'wss://broker.test/relay', ...extra });

(async () => {
  const browser = await chromium.launch();
  const failures = [];
  // idp: how the identity provider behaves. spendAfter and answerAfter are
  // what a refresh grant takes before and after it spends the token.
  const scenario = async (name, run, idp = {}, session = {}) => {
    const ctx = await browser.newContext();
    const st = { live: new Set(['r0']), revoked: [], grants: 0, seen: [], n: 0 };
    try {
      await ctx.route('https://**/*', async (r) => {
        const req = r.request();
        const u = new URL(req.url());
        const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify(o) }).catch(() => undefined);
        if (u.host === 'site.test') return r.fulfill(u.pathname === '/client.js' ? { contentType: 'text/javascript', body: clientBundle } : { contentType: 'text/html', body: sitePage });
        const form = new URLSearchParams(req.postData() || '');
        if (/r\d|revoke/.test(`${u.href} ${req.postData() || ''}`)) st.seen.push(`${u.host}${u.pathname}${u.search}`);
        if (u.host !== 'idp.test') return json({}, 404);
        switch (u.pathname) {
          case '/auth/v1/': return r.fulfill({ contentType: 'text/html', body: framePage });
          case '/auth/v1/privasys-auth-frame.iife.js': return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
          case '/wallet/platforms': return json({ platforms: [{ audience: 'privasys-platform' }] });
          case '/session/client-origin': return json({ allowed: true });
          case '/token': {
            st.grants++;
            await sleep(idp.spendAfter ?? 0);
            if (!st.live.delete(form.get('refresh_token'))) return json({ error: 'invalid_grant' }, 400);
            const next = `r${++st.n}`;
            st.live.add(next);
            await sleep(idp.answerAfter ?? 0);
            return json({ access_token: jwt(next), refresh_token: next, expires_in: 3600 });
          }
          case '/session/revoke-token':
            assert.equal(req.method(), 'POST');
            st.revoked.push(form.get('token'));
            if (idp.revoke === 'down') return r.abort();
            if (idp.revoke === 'slow') return undefined;
            assert.equal(form.get('client_id'), 'site');
            st.live.delete(form.get('token'));
            return r.fulfill({ status: 200, body: '' });
          default: return json({});
        }
      });
      const page = await ctx.newPage();
      await page.goto('https://site.test/');
      const inFrame = async (fn, arg) => {
        await page.evaluate(() => new Promise((resolve) => {
          const f = document.createElement('iframe'); f.src = 'https://idp.test/auth/v1/?t'; f.onload = () => resolve(); document.body.append(f); window.__t = f;
        }));
        const out = await page.frames().find((f) => f.url().endsWith('?t')).evaluate(fn, arg);
        await page.evaluate(() => window.__t.remove());
        return out;
      };
      const write = (s) => inFrame((v) => localStorage.setItem('privasys_sessions', JSON.stringify(v)), [s]);
      const stored = () => inFrame(() => JSON.parse(localStorage.getItem('privasys_sessions') || '[]')[0]?.refreshToken ?? null);
      await write(record('r0', session));
      const start = (p) => p.evaluate(async () => {
        window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'App' });
        await window.auth.connect();
      });
      await start(page);
      // A message as a page can post it itself, with whatever it likes in it.
      const post = (p, msg, answer) => p.evaluate(([m, a]) => new Promise((resolve) => {
        const win = [...document.querySelectorAll('iframe')].find((f) => f.src.startsWith('https://idp.test/auth/v1/')).contentWindow;
        const id = 'raw-' + Math.random();
        addEventListener('message', (e) => { if (e.source === win && e.data?.type === a && e.data.id === id) resolve(e.data); });
        win.postMessage({ ...m, id, clientId: 'site' }, 'https://idp.test');
      }), [msg, answer]);
      const renew = (p) => post(p, { type: 'privasys:renew-session' }, 'privasys:renew-session:response');
      const signOut = async (p) => {
        const ms = await p.evaluate(async () => { const t = performance.now(); await window.auth.signOut(); return performance.now() - t; });
        assert.ok(ms < 1000, `the page waited ${Math.round(ms)} ms`);
      };
      const until = async (pred, what) => {
        for (const end = Date.now() + 8000; !(await pred());) {
          if (Date.now() > end) throw new Error('timed out: ' + what);
          await sleep(50);
        }
      };
      await run({ ctx, page, st, start, write, stored, post, renew, signOut, until });
      for (const where of st.seen) assert.match(where, /^idp\.test\/(token|session\/revoke-token)$/, 'a token went to ' + where);
      console.log('ok   ' + name);
    } catch (e) {
      failures.push(name);
      console.error(`FAIL ${name}\n${e.stack || e}`);
    } finally {
      await ctx.close();
    }
  };

  const jobs = [
    ['a sign-out ends the refresh token', async ({ page, st, signOut, until, stored }) => {
      await signOut(page);
      await until(() => !st.live.size, 'the token to end');
      assert.deepEqual([st.revoked, await stored()], [['r0'], null]);
    }],
    ['whatever address the page names', async ({ page, st, post, until }) => {
      const evil = 'https://evil.test';
      await post(page, { type: 'privasys:clear-session', authOrigin: evil, idpBase: evil, origin: evil, url: evil, config: { authOrigin: evil } }, 'privasys:session-cleared');
      await until(() => !st.live.size, 'the token to end');
    }],
    ...['down', 'slow'].map((revoke) => [`the page does not wait when the identity provider is ${revoke}`, async ({ page, st, signOut, stored, until }) => {
      await signOut(page);
      assert.equal(await stored(), null);
      await until(() => st.revoked.length, 'the call');
    }, { revoke }]),
    ...[['before', { answerAfter: 900 }], ['after', { spendAfter: 900 }]].flatMap(([when, idp]) => ['this', 'another'].map((tab) =>
      [`a renewal in ${tab} tab that spent the token ${when} the sign-out leaves none`, async ({ ctx, page, st, start, renew, signOut, stored, until }) => {
        let other = page;
        if (tab === 'another') {
          other = await ctx.newPage();
          await other.goto('https://site.test/');
          await start(other);
        }
        const renewed = renew(other);
        await until(() => st.grants === 1 && (when === 'after' || st.n === 1), 'the grant');
        await signOut(page);
        await renewed;
        await until(() => !st.live.size, 'every token to end, left: ' + [...st.live]);
        await sleep(200);
        assert.deepEqual([[...st.live], await stored(), st.grants], [[], null, 1]);
      }, idp])),
    ['a newer sign-in keeps its token, the renewal it overtook ends its own', async ({ page, st, renew, write, stored, until }) => {
      const renewed = renew(page);
      await until(() => st.n === 1, 'the grant');
      st.live.add('r50');
      await write(record('r50'));
      await renewed;
      await until(() => !st.live.has('r1'), 'the overtaken token to end');
      assert.deepEqual([[...st.live], await stored()], [['r50'], 'r50']);
    }, { answerAfter: 900 }],
    ['a renewal alone ends nothing', async ({ page, st, renew, stored }) => {
      await renew(page);
      await sleep(200);
      assert.deepEqual([st.revoked, [...st.live], await stored()], [[], ['r1'], 'r1']);
    }],
    ['a session no app can be approved from ends its token too', async ({ page, st, post, until }) => {
      await post(page, { type: 'privasys:voucher-request', host: 'app.test', appName: 'App' }, 'privasys:voucher-request:response');
      await until(() => !st.live.size, 'the token to end');
    }, {}, { pushToken: 'prh1.' + 'A'.repeat(22) }],
  ];
  const queue = [...jobs];
  await Promise.all(Array.from({ length: 5 }, async () => { for (let j; (j = queue.shift());) await scenario(...j); }));
  await browser.close();
  if (failures.length) { console.error(`${failures.length} of ${jobs.length} failed`); process.exit(1); }
  console.log(`sign-out ends the refresh token: ${jobs.length} cases passed`);
})().catch((e) => { console.error(e); process.exit(1); });
