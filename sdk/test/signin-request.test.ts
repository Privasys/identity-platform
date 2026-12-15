// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { lookupSigninRequest, sanitiseSigninRequest, signinAllowed } from '../src/frame-host/idp-approvals';

const SESSION = '0123456789abcdef0123456789abcdef';
const b64url = (s: string) => Buffer.from(s).toString('base64url');
const qr = (sessionId: string) => 'https://privasys.id/scp?p=' + b64url(JSON.stringify({
    sessionId, clientId: 'privasys-insights', appName: 'Shop analytics', brokerUrl: 'wss://relay.privasys.org/relay',
}));

// Only https://privasys.id embedding https://privasys.id runs a hosted sign-in.
test('a hosted sign-in runs only on privasys.id, in its own frame', () => {
    assert.equal(signinAllowed('https://privasys.id', 'https://privasys.id'), true);
    for (const [page, frame] of [
        ['https://evil.example', 'https://privasys.id'],
        ['https://privasys.id.evil.example', 'https://privasys.id'],
        ['https://sub.privasys.id', 'https://privasys.id'],
        ['http://privasys.id', 'https://privasys.id'],
        ['https://privasys.id:443', 'https://privasys.id'],
        ['https://privasys.id', 'https://evil.example'],
        ['null', 'https://privasys.id'],
        ['', 'https://privasys.id'],
    ]) {
        assert.equal(signinAllowed(page, frame), false, `${page} in ${frame}`);
    }
});

test('a session id is 32 lowercase hex and nothing else', () => {
    assert.equal(sanitiseSigninRequest({ sessionId: SESSION }), SESSION);
    for (const v of [undefined, null, SESSION, { sessionId: SESSION.toUpperCase() }, { sessionId: SESSION + 'a' },
        { sessionId: 'x'.repeat(32) }, { sessionId: 42 }, {}]) {
        assert.equal(sanitiseSigninRequest(v), undefined, JSON.stringify(v));
    }
});

// What the gate shows comes from the identity provider's answer, which must
// be about the session asked for and poll the hosted status route.
test('the lookup takes what privasys.id states, about this session only', async () => {
    const realFetch = globalThis.fetch;
    let answer: Record<string, unknown> = {};
    let asked = '';
    globalThis.fetch = (async (url: unknown, init?: { credentials?: string }) => {
        asked = String(url) + ' ' + (init?.credentials ?? '');
        return new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }) as typeof fetch;
    try {
        const good = {
            session_id: SESSION, client_id: 'privasys-insights', qr_payload: qr(SESSION),
            poll_url: 'https://privasys.id/signin/status?session_id=' + SESSION,
            app_name: 'Shop analytics', return_host: 'dash.apps.privasys.org',
        };
        answer = good;
        const got = await lookupSigninRequest('https://privasys.id', SESSION);
        assert.equal(asked, 'https://privasys.id/signin/session?session_id=' + SESSION + ' same-origin');
        assert.equal(got.appName, 'Shop analytics');
        assert.equal(got.returnHost, 'dash.apps.privasys.org');
        assert.equal(got.clientId, 'privasys-insights');
        assert.equal(got.brokerUrl, 'wss://relay.privasys.org/relay');
        for (const bad of [
            { ...good, session_id: 'f'.repeat(32) },
            { ...good, qr_payload: qr('f'.repeat(32)) },
            { ...good, poll_url: 'https://evil.example/signin/status?session_id=' + SESSION },
            { ...good, poll_url: 'https://privasys.id/session/status?session_id=' + SESSION },
        ]) {
            answer = bad;
            await assert.rejects(lookupSigninRequest('https://privasys.id', SESSION), /cannot run here/, JSON.stringify(bad).slice(0, 80));
        }
    } finally {
        globalThis.fetch = realFetch;
    }
});
