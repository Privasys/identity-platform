// The frame renders in privasys.id's origin: the app name a page gives it is
// never parsed as markup, the name privasys.id registered for the client is
// shown in its place, and the frame works under the Content-Security-Policy
// privasys.id serves on /auth/* (no inline script). Run after `npm run build`:
// `node e2e/frame-app-name.cjs`. FRAME_BUNDLE=<path> runs it against another build.
const fs = require('fs');
const assert = require('assert/strict');
const { chromium } = require(process.cwd() + '/node_modules/playwright');

const frameBundle = fs.readFileSync(process.env.FRAME_BUNDLE || 'dist/privasys-auth-frame.iife.js', 'utf8');
const clientBundle = fs.readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const framePage = '<!doctype html><html><head><title>auth</title></head><body><script src="/auth/v1/privasys-auth-frame.iife.js"></script></body></html>';
const sitePage = '<!doctype html><html><body><div id="gate" style="height:640px"></div><script src="/client.js"></script></body></html>';
// As idp/deploy/Caddyfile serves /auth/*.
const CSP = "frame-ancestors *; script-src 'self'; object-src 'none'; base-uri 'none'";
const HOSTILE = '<img src=x onerror="document.title=\'pwned\'">Hostile';

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  await ctx.addInitScript(() => {
    const attach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init) { return attach.call(this, { ...init, mode: 'open' }); };
  });
  let clientName = null;
  const cspViolations = [];
  await ctx.route('https://**/*', async (r) => {
    const u = new URL(r.request().url());
    if (u.host === 'idp.test') {
      if (u.pathname === '/auth/v1/') return r.fulfill({ contentType: 'text/html', headers: { 'Content-Security-Policy': CSP }, body: framePage });
      if (u.pathname === '/auth/v1/privasys-auth-frame.iife.js') return r.fulfill({ contentType: 'text/javascript', body: frameBundle });
      if (u.pathname === '/wallet/platforms') return r.fulfill({ contentType: 'application/json', body: '{"platforms":[{"audience":"privasys-platform"}]}' });
      if (u.pathname === '/authorize') {
        return r.fulfill({ contentType: 'application/json', body: JSON.stringify({
          session_id: 's1', qr_payload: 'https://privasys.id/scp?p=x', poll_url: 'https://idp.test/session/status?session_id=s1',
          expires_in: 300, relays: [], ...(clientName ? { client_name: clientName } : {}) }) });
      }
      if (u.pathname.startsWith('/session/status')) return r.fulfill({ contentType: 'application/json', body: '{"status":"pending"}' });
      return r.fulfill({ contentType: 'application/json', body: '{}' });
    }
    if (u.host === 'site-a.test') {
      if (u.pathname === '/client.js') return r.fulfill({ contentType: 'text/javascript', body: clientBundle });
      return r.fulfill({ contentType: 'text/html', body: sitePage });
    }
    return r.fulfill({ status: 404, body: '' });
  });

  // Opens a sign-in gate with the hostile name and returns what the frame shows.
  // inline: in a container (a heading names the app); modal: full page (the
  // brand panel names it too).
  const open = async (modal) => {
    const page = await ctx.newPage();
    page.on('console', (m) => { if (/Content Security Policy/i.test(m.text())) cspViolations.push(m.text()); });
    await page.goto('https://site-a.test/');
    await page.evaluate(({ name, modal }) => {
      new Privasys.AuthFrame({ authOrigin: 'https://idp.test', clientId: 'c1', appName: name, brokerUrl: 'wss://broker.test/relay' })
        .connect(modal ? {} : { container: document.getElementById('gate') }).catch(() => undefined);
    }, { name: HOSTILE, modal });
    // The gate's frame (the page also embeds the session frame, with no UI).
    let frame;
    for (let i = 0; i < 150 && !frame; i++) {
      for (const x of page.frames()) {
        if (!x.url().startsWith('https://idp.test/auth/v1/')) continue;
        if (await x.evaluate(() => !!document.querySelector('[data-privasys-auth]')).catch(() => false)) frame = x;
      }
      if (!frame) await page.waitForTimeout(100);
    }
    assert.ok(frame, 'the frame loaded');
    await frame.waitForFunction(() => {
      const root = document.querySelector('[data-privasys-auth]')?.shadowRoot;
      return root && root.querySelector('.auth-panel-heading');
    }, null, { timeout: 15000 });
    const shown = await frame.evaluate(() => {
      const root = document.querySelector('[data-privasys-auth]').shadowRoot;
      return {
        heading: root.querySelector('.auth-panel-heading')?.textContent ?? '',
        text: root.querySelector('.brand-panel-desc')?.textContent ?? '',
        strong: root.querySelector('.brand-panel-desc strong')?.textContent ?? '',
        hostileImg: root.querySelectorAll('img[src="x"]').length,
        title: document.title,
      };
    });
    await page.close();
    return shown;
  };

  for (const modal of [true, false]) {
    const where = modal ? 'modal' : 'inline';
    // No registered name: the page's name, as literal text.
    clientName = null;
    const hinted = await open(modal);
    assert.equal(hinted.hostileImg, 0, where + ': no element is made from the page\'s name');
    assert.equal(hinted.title, 'auth', where + ': no script of the page\'s name ran');
    assert.ok(hinted.heading.includes('<img src=x'), where + ': the name shows as text: ' + JSON.stringify(hinted));
    if (modal) assert.ok(hinted.strong.includes('<img src=x'), 'the brand panel shows the name as text: ' + JSON.stringify(hinted));

    // A registered name: shown in place of the page's.
    clientName = 'Registered App';
    const registered = await open(modal);
    assert.equal(registered.heading, 'Sign in to Registered App', where + ': ' + JSON.stringify(registered));
    if (modal) assert.equal(registered.strong, 'Registered App', 'the brand panel: ' + JSON.stringify(registered));
    assert.ok(!(registered.heading + registered.text).includes('Hostile'), where + ': the page\'s name is not shown');
    assert.equal(registered.hostileImg, 0);
  }

  assert.deepEqual(cspViolations, [], 'the frame runs under the CSP with no violation');
  console.log('frame-app-name: all checks passed');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
