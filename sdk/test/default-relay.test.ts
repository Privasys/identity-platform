// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { DEFAULT_RELAY_URL, relayOf } from '../src/default-relay';
import { isRelayToken } from '../src/reach-handle';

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

// With the default relay every session has a relay, so the voucher push must
// itself refuse a reach handle: it is for privasys.id's /session/notify only.
test('only a phone token goes to the relay, never a reach handle', () => {
    assert.ok(isRelayToken('ExponentPushToken[abc]'));
    for (const v of ['prh1.AAAAAAAAAAAAAAAAAAAAAA', 'prh1.', 'prh1.short', '', undefined, null, 42]) {
        assert.equal(isRelayToken(v), false, String(v));
    }
});

test('the voucher push refuses what is not a phone token before it sends anything', () => {
    const bridge = readFileSync(new URL('../src/frame-host/sealed-bridge.ts', import.meta.url), 'utf8');
    const guard = bridge.indexOf("if (!pushToken || !session.brokerUrl) throw new Error('no-push');");
    const fn = bridge.indexOf('export async function requestVoucherPush');
    const send = bridge.indexOf('/notify`', fn);
    const read = bridge.indexOf('const pushToken = approvalTokenOf(session);');
    assert.ok(fn >= 0 && read > fn && guard > read && send > guard);
    assert.equal(bridge.slice(fn).split('/notify`').length, 2, 'one relay send in the voucher push and after');
});
