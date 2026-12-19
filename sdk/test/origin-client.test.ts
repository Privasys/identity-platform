// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { messageAllowed, namedClient, originClientAllowed, resetServedOriginClient } from '../src/frame-host/origin-client';

// A frame directly under the top page, or nested deeper.
function frameUnder(depth: 1 | 2, ancestors?: string[]): Window {
    const top = {} as Window;
    const parent = depth === 1 ? top : ({} as Window);
    return {
        parent, top,
        location: { ancestorOrigins: ancestors ? Object.assign([...ancestors], { contains: () => false, item: () => null }) : undefined },
    } as unknown as Window;
}

test('a registered client passes, whatever the page', () => {
    assert.equal(originClientAllowed('my-site', 'https://evil.example', frameUnder(2)), true);
    assert.equal(originClientAllowed(undefined, 'https://evil.example', frameUnder(2)), true);
});

test('an origin client is served only to its own origin', () => {
    const w = frameUnder(1, ['https://shop.example']);
    assert.equal(originClientAllowed('origin:https://shop.example', 'https://shop.example', w), true);
    for (const page of ['https://evil.example', 'https://a.shop.example', 'http://shop.example', 'https://shop.example:8443']) {
        assert.equal(originClientAllowed('origin:https://shop.example', page, w), false, page);
    }
    assert.equal(originClientAllowed('origin:https://shop.example/', 'https://shop.example', w), false);
});

test('an origin client is served only when its page is the top window', () => {
    assert.equal(originClientAllowed('origin:https://shop.example', 'https://shop.example', frameUnder(2)), false);
    // The browser says the frame has two ancestors: the page is framed.
    assert.equal(originClientAllowed('origin:https://shop.example', 'https://shop.example',
        frameUnder(1, ['https://shop.example', 'https://evil.example'])), false);
    // No ancestorOrigins (Firefox): parent === top decides.
    assert.equal(originClientAllowed('origin:https://shop.example', 'https://shop.example', frameUnder(1)), true);
});

test('the client a message names', () => {
    assert.equal(namedClient({ clientId: 'a' }), 'a');
    assert.equal(namedClient({ config: { clientId: 'b' } }), 'b');
    assert.equal(namedClient({}), undefined);
    assert.equal(namedClient(null), undefined);
});

test('a message that names no client is checked as the served origin client', () => {
    resetServedOriginClient();
    const top = frameUnder(1, ['https://shop.example']);
    // Before any origin client: a clientless message passes (registered clients).
    assert.equal(messageAllowed({}, 'https://evil.example', top), true);
    // An origin client's init, from its own origin at the top.
    assert.equal(messageAllowed({ config: { clientId: 'origin:https://shop.example' } }, 'https://shop.example', top), true);
    // Clientless check and token messages after it: only from that origin, at the top.
    assert.equal(messageAllowed({ type: 'privasys:check-session' }, 'https://evil.example', top), false);
    assert.equal(messageAllowed({ type: 'privasys:get-token-for-audience' }, 'https://evil.example', top), false);
    assert.equal(messageAllowed({ type: 'privasys:session:request' }, 'https://shop.example', frameUnder(2)), false);
    assert.equal(messageAllowed({ type: 'privasys:session:request' }, 'https://shop.example', top), true);
    // A refused origin client is not remembered.
    resetServedOriginClient();
    assert.equal(messageAllowed({ clientId: 'origin:https://shop.example' }, 'https://evil.example', top), false);
    assert.equal(messageAllowed({}, 'https://evil.example', top), true);
    resetServedOriginClient();
});
