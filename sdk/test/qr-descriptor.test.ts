// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import { generateQRPayload } from '../src/qr';

// The wallet fetches the descriptor from the relay and accepts it only if its
// SHA-256 starts with the 16 bytes the QR and the push carry.
test('the QR pins the first 16 bytes of the SHA-256 of the descriptor it publishes', async () => {
    let body = '';
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (_url: unknown, init?: { body?: unknown }) => {
        body = String(init?.body ?? '');
        return new Response(null, { status: 201 });
    }) as typeof fetch;
    try {
        const qr = await generateQRPayload({
            rpId: 'privasys.id',
            brokerUrl: 'wss://relay.example/relay',
            appName: 'Example',
            requestedAttributes: ['email'],
        });
        await qr.descriptorPublished;
        assert.ok(body.length > 0, 'the descriptor was published');
        const want = createHash('sha256').update(body).digest().subarray(0, 16).toString('base64url');
        assert.equal(qr.descriptorHash, want);
        assert.ok(qr.payload.includes(want), 'the QR link carries the same hash');
    } finally {
        globalThis.fetch = realFetch;
    }
});
