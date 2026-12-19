// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { DEFAULT_RELAY_URL, relayOf } from '../src/default-relay';

test('a page that names no relay gets the default one', () => {
    assert.equal(relayOf({}), DEFAULT_RELAY_URL);
    assert.equal(relayOf({ brokerUrl: '' }), DEFAULT_RELAY_URL);
    assert.equal(relayOf({ brokerUrl: undefined }), DEFAULT_RELAY_URL);
    assert.equal(relayOf({ brokerUrl: 42 as unknown as string }), DEFAULT_RELAY_URL);
});

test('a page that names a relay keeps it', () => {
    assert.equal(relayOf({ brokerUrl: 'wss://relay.example/relay' }), 'wss://relay.example/relay');
});

// The frame remembers a wallet only with a relay in its config. It once saw
// none where the gate used the default: sign-ins worked and no wallet was
// remembered. Both must take the relay from relayOf.
test('the gate and the frame take the relay from the same place', () => {
    const ceremony = readFileSync(new URL('../src/frame-host/ceremony.ts', import.meta.url), 'utf8');
    const gate = readFileSync(new URL('../src/ui/auth-ui.ts', import.meta.url), 'utf8');
    assert.match(ceremony, /config\.brokerUrl = relayOf\(config\);/);
    assert.match(gate, /brokerUrl: relayOf\(config\),/);
    assert.doesNotMatch(gate, /wss:\/\/relay\.privasys\.org/);
});
