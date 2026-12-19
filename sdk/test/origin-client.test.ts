// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { namedClient, originClientAllowed } from '../src/frame-host/origin-client';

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
