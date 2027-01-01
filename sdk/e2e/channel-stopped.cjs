// A sealed channel that stops is never left without a card or a banner
// (AuthFrame's own screens):
//  - declining the card leaves the banner, and declining it again from the
//    banner brings the banner back, for as long as the channel is stopped;
//  - a stop behind another screen, or behind the gate, is shown once that
//    closes, and not when the channel came back meanwhile;
//  - a second stop behind a declined card stays in the banner, which goes on
//    to it once the first is back;
//  - a card that another screen replaced does not block the next ones.
// Run after `npm run build`: `node e2e/channel-stopped.cjs`.
const fs = require('fs');
const assert = require('assert/strict');
const { createECDH, randomBytes } = require('crypto');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync(process.env.OLD_CLIENT || 'dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><script src="/client.js"></script></body></html>';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const token = `${b64({ alg: 'none' })}.${b64({ aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 900, sid: 's1', sub: 'u' })}.x`;
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS' };

(async () => {
  const encPub = createECDH('prime256v1').generateKeys();
  const voucher = Buffer.concat([Buffer.from([0xaa]), ...[...Array(10).keys()].map((k) =>
    k === 6 ? Buffer.concat([Buffer.from([k, 0x58, 65]), encPub]) : Buffer.from([k, 0]))]).toString('base64url');
  const browser = await chromium.launch();

  const open = async () => {
    const opened = [];
    const ctx = await browser.newContext();
    await ctx.route('https://**/*', async (r) => {
      const u = new URL(r.request().url());
      const json = (o) => r.fulfill({ contentType: 'application/json', headers: CORS, body: JSON.stringify(o) });
      if (r.request().method() === 'OPTIONS') return r.fulfill({ status: 204, headers: CORS, body: '' });
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      if (u.host === 'site.test') return r.fulfill({ contentType: 'text/html', body: sitePage });
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', body: framePage });
      if (u.pathname.endsWith('privasys-auth-frame.iife.js')) return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/wallet/platforms') return json({ platforms: [{ audience: 'privasys-platform' }] });
      if (u.pathname === '/session/client-origin') return json({ allowed: true });
      if (u.pathname === '/authorize') return json({ session_id: 'x', poll_url: 'https://idp.test/session/status', qr_payload: 'https://idp.test/qr?p=abc', requested_attributes: [] });
      if (u.pathname === '/session/status') return json({ authenticated: false });
      if (/\/encauth\/use$/.test(u.pathname)) return json({ v: 1, payload: voucher, hw_sig: '', idp_sig: '' });
      if (u.pathname === '/__privasys/session-bootstrap') opened.push(u.host);
      if (u.pathname === '/__privasys/session-bootstrap') return u.host === 'down.test'
        ? r.fulfill({ status: 503, headers: CORS, body: '' })
        : json({ session_id: randomBytes(16).toString('base64url'), enc_pub: encPub.toString('base64url'), sub: 'u' });
      return json({});
    });
    const page = await ctx.newPage();
    await page.goto('https://site.test/');
    await page.evaluate(() => new Promise((resolve) => {
      document.body.append(Object.assign(document.createElement('iframe'), { src: 'https://idp.test/auth/v1/', onload: resolve }));
    }));
    const idpFrame = () => page.frames().find((f) => f.url().startsWith('https://idp.test/auth/v1/'));
    await idpFrame().evaluate((s) => localStorage.setItem('privasys_sessions', JSON.stringify([s])), {
      rpId: 'privasys.id', authenticatedAt: Date.now(), refreshToken: 'rt', scope: 'openid offline_access', platform: 'privasys-platform',
      clientId: 'site', token, method: 'wallet', wallet: true, pushToken: 'ExponentPushToken[x]', brokerUrl: 'wss://broker.test/relay' });
    await page.evaluate(async () => {
      document.querySelector('iframe').remove();
      window.auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'site', appName: 'Shop' });
      await auth.connect();
      window.a = await auth.app('a.test');
      window.b = await auth.app('b.test');
    });
    const root = (role) => `[...document.body.children].find((e) => e.shadowRoot && e.getAttribute('role') === '${role}')?.shadowRoot`;
    const text = (role) => page.evaluate(`${root(role)}?.textContent ?? null`);
    const s = {
      page,
      opened,
      // The persistent frame is the first one mounted.
      says: (host, status, reason) => idpFrame().evaluate((m) => parent.postMessage(m, '*'), { type: 'privasys:session:state', host, status, reason }),
      stop: (host) => s.says(host, 'signed-out', 'signed-in-again'),
      card: () => text('dialog'),
      banner: () => text('status'),
      press: (role, label) => page.evaluate(`(() => { const b = [...${root(role)}.querySelectorAll('button')].find((x) => x.textContent.includes(${JSON.stringify(label)})); if (!b) throw new Error('no button'); b.click(); })()`),
      until: async (what, pred) => {
        for (let i = 0; i < 80; i++) { if (await pred()) return; await page.waitForTimeout(100); }
        assert.fail(`${what}; card: ${await s.card()}; banner: ${await s.banner()}`);
      },
      shown: (what) => s.until(what, async () => /Not now/.test(await s.card() ?? '')),
      reminded: (what) => s.until(what, async () => await s.card() === null && /Approve/.test(await s.banner() ?? '')),
      still: async (what, pred) => { await page.waitForTimeout(600); assert.ok(await pred(), `${what}; card: ${await s.card()}; banner: ${await s.banner()}`); },
      state: (ch) => page.evaluate(`${ch}.state`),
      close: () => ctx.close(),
    };
    return s;
  };

  const cases = {
    'the banner comes back after every refusal': async (s) => {
      await s.stop('a.test');
      await s.shown('the card');
      for (const round of [1, 2, 3]) {
        await s.press('dialog', 'Not now');
        await s.reminded(`the banner, refusal ${round}`);
        await s.press('status', 'Approve');
        await s.shown(`the card from the banner, ${round}`);
        assert.equal(await s.banner(), null, 'the card takes the banner away');
      }
      await s.press('dialog', 'Reconnect');
      await s.until('back', async () => await s.state('a') === 'ok');
      await s.still('nothing left on screen', async () => await s.card() === null && await s.banner() === null);
    },
    'a stop behind another screen is shown once that closes': async (s) => {
      await s.page.evaluate(() => { window.down = auth.app('down.test').then(() => 'open', (e) => e.code); });
      await s.until('another screen', async () => /Trying again in/.test(await s.card() ?? ''));
      await s.stop('a.test');
      await s.still('the other screen stays', async () => /Trying again in/.test(await s.card() ?? ''));
      await s.press('dialog', 'Cancel');
      await s.shown('then the card');
      assert.equal(await s.page.evaluate(() => window.down), 'cancelled');
      await s.press('dialog', 'Reconnect');
      await s.until('back', async () => await s.state('a') === 'ok');
    },
    'a stop behind the gate is shown once that closes': async (s) => {
      await s.page.evaluate(() => { window.more = auth.connect({ attributes: ['email'] }).then(() => 'in', (e) => e.code); });
      await s.until('the gate', () => s.page.evaluate(() => document.querySelectorAll('iframe').length > 1));
      await s.stop('a.test');
      await s.still('nothing over the gate', async () => await s.card() === null);
      await s.page.evaluate(() => auth.cancel());
      assert.equal(await s.page.evaluate(() => window.more), 'cancelled');
      await s.shown('then the card');
    },
    'a channel that came back meanwhile is not mentioned': async (s) => {
      await s.page.evaluate(() => { window.more = auth.connect({ attributes: ['email'] }).catch(() => undefined); });
      await s.until('the gate', () => s.page.evaluate(() => document.querySelectorAll('iframe').length > 1));
      await s.stop('a.test');
      await s.page.waitForTimeout(200);
      await s.says('a.test', 'ok');
      await s.page.evaluate(() => auth.cancel());
      await s.still('nothing shown', async () => await s.card() === null && await s.banner() === null);
    },
    'a stop that is over when the other screen closes is not mentioned': async (s) => {
      await s.page.evaluate(() => { window.down = auth.app('down.test').catch(() => undefined); });
      await s.until('another screen', async () => /Trying again in/.test(await s.card() ?? ''));
      await s.stop('a.test');
      await s.stop('b.test');
      await s.page.waitForTimeout(200);
      await s.says('a.test', 'ok');
      const before = s.opened.filter((h) => h === 'a.test').length;
      await s.press('dialog', 'Cancel');
      await s.shown('the card for the one still stopped');
      assert.equal(s.opened.filter((h) => h === 'a.test').length, before, 'the one that is back is left alone');
      await s.press('dialog', 'Reconnect');
      await s.until('that one is back', async () => await s.state('b') === 'ok');
      await s.still('nothing left', async () => await s.card() === null && await s.banner() === null);
    },
    'a second stop waits in the banner, and follows the first': async (s) => {
      await s.stop('a.test');
      await s.shown('the card');
      await s.stop('b.test');
      await s.press('dialog', 'Not now');
      await s.reminded('one banner');
      await s.still('no second card', async () => await s.card() === null);
      await s.press('status', 'Approve');
      await s.shown('the first again');
      await s.says('b.test', 'signed-out', 'signed-in-again');
      await s.still('no banner under the card', async () => await s.banner() === null);
      await s.press('dialog', 'Reconnect');
      await s.until('the first is back', async () => await s.state('a') === 'ok');
      await s.reminded('the banner is about the second');
      await s.press('status', 'Approve');
      await s.shown('the second');
      await s.press('dialog', 'Reconnect');
      await s.until('the second is back', async () => await s.state('b') === 'ok');
      await s.still('nothing left', async () => await s.card() === null && await s.banner() === null);
    },
    'another channel that reconnects by itself leaves the banner': async (s) => {
      await s.stop('a.test');
      await s.shown('the card');
      await s.press('dialog', 'Not now');
      await s.reminded('the banner');
      await s.says('b.test', 'recovering');
      await s.until('reconnecting', async () => !/Approve/.test(await s.banner() ?? 'Approve'));
      await s.says('b.test', 'ok');
      await s.reminded('the banner again');
    },
    'a replaced card blocks nothing': async (s) => {
      await s.stop('a.test');
      await s.shown('the card');
      await s.page.evaluate(() => { window.down = auth.app('down.test').then(() => 'open', (e) => e.code); });
      await s.until('another screen in its place', async () => /Trying again in/.test(await s.card() ?? ''));
      await s.press('dialog', 'Cancel');
      await s.reminded('the banner for the card that went');
      await s.stop('b.test');
      await s.shown('the next card');
    },
    'after destroy() nothing comes': async (s) => {
      await s.stop('a.test');
      await s.shown('the card');
      await s.page.evaluate(() => auth.destroy());
      await s.still('nothing', async () => await s.card() === null && await s.banner() === null);
    },
    'nor after destroy() with a stop behind another screen': async (s) => {
      await s.page.evaluate(() => { window.down = auth.app('down.test').catch(() => undefined); });
      await s.until('another screen', async () => /Trying again in/.test(await s.card() ?? ''));
      await s.stop('a.test');
      await s.page.waitForTimeout(200);
      await s.page.evaluate(() => auth.destroy());
      await s.page.waitForTimeout(1500); // past the countdown's next second
      await s.still('nothing', async () => await s.card() === null && await s.banner() === null);
    },
  };
  let failed = 0;
  await Promise.all(Object.entries(cases).map(async ([name, run]) => {
    const s = await open();
    try { await run(s); console.log('ok   ' + name); } catch (e) { failed++; console.error(`FAIL ${name}\n${e.stack || e}`); }
    await s.close();
  }));
  await browser.close();
  if (failed) { console.error(`${failed} failed`); process.exit(1); }
  console.log('channel-stopped: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
