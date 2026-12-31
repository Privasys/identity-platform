// The frame confirms a provider sign-in (Google, ...) with a one-time value:
//  - in the gate's own window, and in one the page opens for a gate it draws
//    itself, the page never hearing the value;
//  - an identity provider that sends none still signs in;
//  - a refused value is an error on the page, and a lost answer is retried;
//  - a window with no opener, or opened by another page beside a genuine
//    frame, completes nothing, and the page hears no value.
// The callback page runs test/vectors/provider-callback.js. Run after
// `npm run build`: `node e2e/provider-window.cjs`; BROWSER=firefox or webkit
// for another one.
const fs = require('fs');
const assert = require('assert/strict');
const engine = process.env.BROWSER || 'chromium';
const browserType = require(process.cwd() + '/node_modules/playwright')[engine];

const frameBundle = fs.readFileSync('dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const callbackScript = fs.readFileSync('test/vectors/provider-callback.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><button id="go">go</button><div id="gate" style="height:640px"></div><script src="/client.js"></script></body></html>';
const callbackPage = (script) => `<!doctype html><html><body><div id="wait">wait</div><div id="done" hidden>done</div><div id="failed" hidden>failed<button id="close">close</button></div><script>${script}</script></body></html>`;
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = () => `${b64({ alg: 'ES256' })}.${b64({ sub: 'u', sid: 's1', aud: 'privasys-platform', exp: Math.floor(Date.now() / 1000) + 3600 })}.x`;
const SECRET = 'the-one-time-secret';

(async () => {
  const browser = await browserType.launch();

  const setup = async ({ holds = true, release } = {}) => {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    const idp = { done: false, releases: [], opened: [], released: 0 };
    await ctx.addInitScript(() => {
      const attach = Element.prototype.attachShadow;
      Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
      if (location.host !== 'idp.test') {
        window.heard = [];
        window.addEventListener('message', (e) => window.heard.push(JSON.stringify(e.data)));
      }
    });
    await ctx.routeWebSocket(/broker\.test/, () => {});
    await ctx.route('https://**/*', async (r) => {
      const u = new URL(r.request().url());
      const json = (o, status = 200) => r.fulfill({ status, contentType: 'application/json', headers: { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }, body: JSON.stringify(o) });
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      if (['shop.test', 'other.test'].includes(u.host)) return r.fulfill({ contentType: 'text/html', body: sitePage });
      if (u.host !== 'idp.test') return r.fulfill({ status: 404, body: '' });
      switch (u.pathname) {
        case '/auth/v1/': return r.fulfill({ contentType: 'text/html', body: framePage });
        case '/auth/v1/privasys-auth-frame.iife.js': return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
        case '/wallet/platforms': return json({ platforms: [{ audience: 'privasys-platform' }] });
        case '/auth/social/providers': return json({ providers: ['google'] });
        case '/authorize': return json({ session_id: 'own', poll_url: 'https://idp.test/session/status?session_id=own', qr_payload: 'https://idp.test/qr?p=abc', requested_attributes: [] });
        // The provider's round is over at once: straight to the callback page.
        case '/auth/social': {
          const session = u.searchParams.get('session_id');
          idp.opened.push(session);
          if (!holds) idp.done = true;
          return r.fulfill({ contentType: 'text/html', body: callbackPage(holds
            ? callbackScript.replace('SESSION', session).replace('SECRET', SECRET)
            : "if (window.opener) { window.opener.postMessage({type:'privasys:social-complete'}, '*'); } window.close();") });
        }
        case '/session/release': {
          const body = r.request().postDataJSON();
          idp.releases.push(body);
          if (release) {
            const answer = release(idp.releases.length);
            if (answer === 'lost') return r.abort();
            if (answer === 'no') return json({ error: 'invalid_request' }, 404);
          }
          idp.done = true;
          return r.fulfill({ status: 204 });
        }
        case '/session/complete': return idp.done ? json({ code: 'c1' }) : json({ error: 'invalid_request' }, 409);
        case '/session/status': return json(idp.done ? { authenticated: true, redirect_uri: 'https://idp.test/cb?code=c1' } : { authenticated: false });
        case '/token': return json({ access_token: jwt(), refresh_token: 'r1', expires_in: 3600 });
        default: return json({});
      }
    });
    return { ctx, idp };
  };

  const signIn = async (opts) => {
    const { ctx, idp } = await setup(opts);
    const page = await ctx.newPage();
    await page.goto('https://shop.test/');
    await page.evaluate((headless) => {
      window.settled = null;
      const auth = new Privasys.AuthFrame({
        authOrigin: 'https://idp.test', clientId: 'c1', appName: 'Shop', brokerUrl: 'wss://broker.test/relay', methods: ['social'],
        ...(headless ? { headless: { onOptions: (o, controls) => {
          document.getElementById('go').onclick = () => controls.start({ method: 'social', provider: 'google' });
          window.offered = true;
        }, onState: (s) => { if (s.state === 'error') window.gateError = s.error || 'error'; } } } : {}),
      });
      auth.connect(headless ? {} : { container: document.getElementById('gate') })
        .then((s) => { window.settled = { method: s.method }; }, (e) => { window.settled = { error: e.message }; });
    }, !!opts.headless);
    const gate = page.frameLocator('#gate iframe');
    if (opts.headless) {
      await page.waitForFunction(() => window.offered, null, { timeout: 8000 });
      await page.click('#go');
    } else {
      await gate.getByRole('button', { name: /google/i }).first().click({ timeout: 8000 });
    }
    let shown = '';
    for (let i = 0; i < 80; i++) {
      const s = await page.evaluate(() => window.settled || (window.gateError ? { error: window.gateError } : null));
      if (s) { shown = s; break; }
      if (!opts.headless) {
        const text = await gate.locator('[data-privasys-auth]').evaluate((h) => h.shadowRoot.textContent, null, { timeout: 500 }).catch(() => '');
        if (/did not finish/.test(text)) { shown = { error: 'Sign-in did not finish' }; break; }
      }
      await page.waitForTimeout(100);
    }
    const heard = await page.evaluate(() => window.heard.join());
    if (process.env.DEBUG) console.log(opts, shown, idp);
    await ctx.close();
    return { shown, idp, heard };
  };

  for (const headless of [false, true]) {
    const how = headless ? 'a page that draws its own gate' : 'the gate';
    const ok = await signIn({ headless });
    assert.deepEqual(ok.shown, { method: 'social' }, `${how}: signs in`);
    assert.deepEqual(ok.idp.releases, [{ session_id: 'own', secret: SECRET }], `${how}: the frame releases its own sign-in, once`);
    assert.ok(!ok.heard.includes(SECRET), `${how}: the page never sees the secret`);

    const before = await signIn({ headless, holds: false });
    assert.deepEqual(before.shown, { method: 'social' }, `${how}: signs in where nothing is held`);
    assert.equal(before.idp.releases.length, 0);

    const lost = await signIn({ headless, release: (n) => (n === 1 ? 'lost' : 'yes') });
    assert.deepEqual(lost.shown, { method: 'social' }, `${how}: a lost answer is asked for again`);
    assert.equal(lost.idp.releases.length, 2);

    const no = await signIn({ headless, release: () => 'no' });
    assert.match(no.shown.error || '', /did not finish|authentication failed/, `${how}: a refused release is an error: ` + JSON.stringify(no.shown));
  }

  // The window opened on its own, as from a link.
  {
    const { ctx, idp } = await setup();
    const page = await ctx.newPage();
    await page.goto('https://idp.test/auth/social?provider=google&session_id=theirs');
    await page.waitForSelector('#failed:not([hidden])');
    assert.deepEqual([idp.releases.length, idp.done], [0, false], 'a window with no opener completes nothing');
    await ctx.close();
  }
  // Opened by another page that also shows a genuine frame with a sign-in of its own.
  {
    const { ctx, idp } = await setup();
    const page = await ctx.newPage();
    await page.goto('https://other.test/');
    await page.evaluate(() => {
      const auth = new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: 'Other', brokerUrl: 'wss://broker.test/relay', methods: ['social'],
        headless: { onOptions: (o, controls) => { document.getElementById('go').onclick = () => {
          // Its own sign-in starts, so its frame listens; then the other window.
          controls.start({ method: 'social', provider: 'google' });
          window.other = window.open('https://idp.test/auth/social?provider=google&session_id=theirs', 'theirs');
        }; window.offered = true; } } });
      auth.connect({}).catch(() => {});
    });
    await page.waitForFunction(() => window.offered);
    await page.click('#go');
    await page.waitForTimeout(3000);
    const heard = await page.evaluate(() => window.heard.join());
    assert.ok(idp.opened.includes('theirs'), 'the other window opened');
    assert.ok(!idp.releases.some((b) => b.session_id === 'theirs'), 'a frame releases no sign-in but its own');
    assert.ok(!heard.includes(SECRET), 'and the page never sees the secret');
    await ctx.close();
  }

  console.log(`provider-window (${engine}): all checks passed`);
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
