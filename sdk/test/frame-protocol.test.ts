// The version check between a page's copy of the SDK and the sign-in frame.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { FRAME_PROTOCOL, MIN_CLIENT_PROTOCOL, SdkVersionError, checkFrame, readyMessage } from '../src/frame-protocol';

const WHERE = 'https://privasys.id/auth/v1/';

test('the frame states its protocol and the oldest client it serves', () => {
    assert.deepEqual(readyMessage(), { type: 'privasys:ready', protocol: FRAME_PROTOCOL, minClient: MIN_CLIENT_PROTOCOL });
    assert.equal(checkFrame(readyMessage(), WHERE), null, 'this build works with itself');
});

test('a frame that states nothing predates the check and is taken as it is', () => {
    assert.equal(checkFrame({ type: 'privasys:ready' }, WHERE), null);
});

test('a client older than the frame serves fails, plainly, naming what to do', () => {
    const e = checkFrame({ protocol: 3, minClient: 2 }, WHERE, 1, 1);
    assert.ok(e instanceof SdkVersionError);
    assert.equal(e.side, 'client');
    assert.match(e.message, /too old/);
    assert.match(e.message, /privasys\.id\/auth\/v1\/privasys-auth-client\.iife\.js/);
});

test('a frame older than the client needs fails, naming the frame', () => {
    const e = checkFrame({ protocol: 1, minClient: 1 }, WHERE, 2, 2);
    assert.ok(e instanceof SdkVersionError);
    assert.equal(e.side, 'frame');
});

test('an older client still served works, with one warning', () => {
    const warnings: string[] = [];
    const warn = console.warn;
    console.warn = (m: string) => warnings.push(m);
    try {
        assert.equal(checkFrame({ protocol: 3, minClient: 1 }, WHERE, 2, 1), null);
        assert.equal(checkFrame({ protocol: 3, minClient: 1 }, WHERE, 2, 1), null);
    } finally {
        console.warn = warn;
    }
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /older than the sign-in frame/);
});
