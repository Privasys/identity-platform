// An answer the app did not seal is never handed to the caller as the app's:
// a gateway that tampers could write it. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { UnsealedAnswerError } from '../src/client/types';
import { PrivasysSession } from '../src/enclave-session';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

/** A session, with no voucher to rebind from, whose every request gets `answer`. */
async function sessionAnswering(answer: () => Response): Promise<PrivasysSession> {
    const pair = async () => (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair;
    const enclave = await pair();
    return PrivasysSession.fromHandshake({
        host: 'app.example.test',
        sessionId: b64u(crypto.getRandomValues(new Uint8Array(16))),
        sdkPrivateKey: (await pair()).privateKey,
        encPub: b64u(new Uint8Array(await crypto.subtle.exportKey('raw', enclave.publicKey))),
        fetchImpl: async () => answer(),
    });
}

const forged = (status: number) => () => new Response('{"ok":true}', {
    status,
    headers: { 'Content-Type': 'application/json', 'X-Privasys-Inner-Status': '200', 'X-Forged': '1' },
});

test('an unsealed answer that looks like a success or an app error fails the call', async () => {
    for (const status of [200, 201, 302, 400, 404, 405, 409]) {
        const session = await sessionAnswering(forged(status));
        const refused = (e: unknown) => e instanceof UnsealedAnswerError && e.status === status;
        await assert.rejects(session.request('POST', '/x', {}), refused);
        await assert.rejects(session.stream('POST', '/x', {}), refused);
        await assert.rejects(session.json('GET', '/x'), refused);
    }
});

test('a status the caller recovers from comes without the body and the headers', async () => {
    for (const status of [401, 403, 429, 500, 502, 503]) {
        const session = await sessionAnswering(forged(status));
        const r = await session.request('POST', '/x', {});
        assert.deepEqual([r.status, r.sealed, r.body.byteLength, [...r.headers].length], [status, false, 0, 0]);
        const s = await session.stream('POST', '/x', {});
        assert.deepEqual([s.status, s.sealed, [...s.headers].length], [status, false, 0]);
        assert.equal((await s.body.getReader().read()).done, true);
    }
});

test('an answer marked as sealed that the keys do not open fails the call', async () => {
    const envelope = new Uint8Array([0xa3, 0x61, 0x76, 1, 0x63, 0x63, 0x74, 0x72, 0, 0x62, 0x63, 0x74, 0x50, ...new Uint8Array(16)]);
    const session = await sessionAnswering(() => new Response(envelope, {
        status: 200,
        headers: { 'Content-Type': 'application/privasys-sealed+cbor' },
    }));
    await assert.rejects(session.request('POST', '/x', {}), { name: 'OperationError' });
    await assert.rejects(session.stream('POST', '/x', {}), { name: 'OperationError' });
});

test('an answer to HEAD has no body to open: the app status only, and no crash', async () => {
    const session = await sessionAnswering(() => new Response(null, {
        status: 200,
        headers: { 'Content-Type': 'application/privasys-sealed-stream+cbor', 'X-Privasys-Inner-Status': '404' },
    }));
    const r = await session.request('HEAD', '/x');
    assert.deepEqual([r.status, r.sealed, r.body.byteLength], [404, true, 0]);
    const s = await session.stream('HEAD', '/x');
    assert.deepEqual([s.status, s.sealed], [404, true]);
    assert.equal((await s.body.getReader().read()).done, true);
    // Any other method still needs a body that opens.
    await assert.rejects(session.stream('GET', '/x'));
});
