// Why a channel stopped, and the reconnect card's text. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Channel } from '../src/client/app-channel';
import { reasonText } from '../src/client/reconnect-prompt';
import { ApprovalRequiredError } from '../src/client/types';

test('a stopped channel says why, and listeners get it; working again clears it', () => {
    const ch = new Channel('app.example.test');
    const seen: unknown[] = [];
    ch.onState((state, ended) => seen.push([state, ended]));
    ch.setState('ok');
    ch.setState('signed-out', { needs: 'approval', reason: 'workload-changed' });
    assert.deepEqual(ch.ended, { needs: 'approval', reason: 'workload-changed' });
    ch.setState('signed-out', { needs: 'sign-in', reason: 'signed-out' });
    ch.setState('reconnecting');
    assert.equal(ch.ended, null);
    ch.setState('signed-out');
    assert.deepEqual(seen, [
        ['ok', null],
        ['signed-out', { needs: 'approval', reason: 'workload-changed' }],
        ['signed-out', { needs: 'sign-in', reason: 'signed-out' }],
        ['reconnecting', null],
        ['signed-out', { needs: 'sign-in', reason: 'signed-out' }],
    ]);
});

test('the same state and reason twice is reported once', () => {
    const ch = new Channel('app.example.test');
    let n = 0;
    ch.onState(() => n++);
    ch.setState('signed-out', { needs: 'approval', reason: 'enc-changed' });
    ch.setState('signed-out', { needs: 'approval', reason: 'enc-changed' });
    assert.equal(n, 1);
});

test('the card explains each reason, with the app name, and takes translations', () => {
    assert.match(reasonText({ needs: 'approval', reason: 'workload-changed' }, 'Harness'), /^Harness was updated/);
    assert.match(reasonText({ needs: 'approval', reason: 'enc-changed' }, 'Harness'), /platform Harness runs on/);
    assert.match(reasonText({ needs: 'sign-in', reason: 'signed-out' }, 'Harness'), /Privasys ID session ended/);
    assert.match(reasonText({ needs: 'sign-in', reason: 'signed-in-again' }, 'Harness'), /signed in again/);
    assert.match(reasonText({ needs: 'approval', reason: 'something-new' }, 'Harness'), /needs your approval again/);
    assert.equal(reasonText({ needs: 'approval', reason: 'workload-changed' }, 'Drive', { 'workload-changed': '{app} a changé.' }), 'Drive a changé.');
});

test('a silent app() that needs the wallet throws a typed error, with the old message', () => {
    const e = new ApprovalRequiredError('workload-changed');
    assert.equal(e.reason, 'workload-changed');
    assert.equal(e.message, 'approval-required:workload-changed');
    assert.equal(new ApprovalRequiredError(null).message, 'approval-required');
});
