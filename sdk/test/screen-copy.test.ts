// The words of the SDK's screens: which screen a reason gets, the app's name,
// a page's overrides, and the countdown. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { approvalScreen, clock, screenCopy, word, requestNodes } from '../src/client/screen-copy';

test('each reason the enclave gives has its own screen', () => {
    assert.equal(approvalScreen('workload-changed'), 'new-version');
    assert.equal(approvalScreen('enc-changed'), 'platform');
    assert.equal(approvalScreen('voucher-expired'), 'expired');
    assert.equal(approvalScreen('voucher-invalid'), 'invalid');
    assert.equal(approvalScreen('rejected'), 'invalid');
    assert.equal(approvalScreen('spend-consent-required'), 'spend');
    assert.equal(approvalScreen(null), 'first');
    assert.equal(approvalScreen('no-voucher'), 'first');
    assert.equal(approvalScreen('something-new'), 'first');
});

test('the app is named, and a page rewords any part', () => {
    const c = screenCopy('new-version', 'Privasys Drive');
    assert.equal(c.title, 'Privasys Drive has a new version');
    assert.equal(c.art, 'new-version');
    assert.ok(c.bullets.length >= 2);
    const { requestTemplate, ...shown } = c;
    assert.ok(!JSON.stringify(shown).includes('{app}'), 'no placeholder left');
    assert.equal(requestTemplate, '{app} asks you to approve its new version');
    assert.equal(c.requestLine, 'Privasys Drive asks you to approve its new version');
    assert.equal(c.request, 'asks you to approve its new version', 'the words after the name, as before');
    const fr = screenCopy('new-version', 'Drive', { 'new-version.heading': 'Approuver {app}', 'new-version.bullet1': 'Vos données restent scellées.' });
    assert.equal(fr.heading, 'Approuver Drive');
    assert.equal(fr.bullets[0], 'Vos données restent scellées.');
    assert.equal(word('approve', 'Drive'), 'Approve in Privasys Wallet');
    assert.equal(word('approve', 'Drive', { approve: 'Approuver' }), 'Approuver');
});

test('the request line is a whole sentence, and a page\'s words from before still follow the name', () => {
    // A language that puts the name last: the whole sentence, everywhere.
    const de = screenCopy('first', 'Drive', { 'first.request': 'Bitte {app} genehmigen' });
    assert.equal(de.requestLine, 'Bitte Drive genehmigen');
    assert.equal(de.request, 'Bitte Drive genehmigen');
    assert.equal(de.requestTemplate, 'Bitte {app} genehmigen');
    // A page's override written before the change: after the name.
    const old = screenCopy('first', 'Drive', { 'first.request': 'veut votre accord' });
    assert.equal(old.requestLine, 'Drive veut votre accord');
    assert.equal(old.request, 'veut votre accord');
    // A value put in for {time} cannot add the app's name.
    const busy = screenCopy('busy', 'Drive', { 'busy.request': '{app} opens in {time}' }, { time: '{app}' });
    assert.equal(busy.requestLine, 'Drive opens in {app}');
    // Drawn: the name is a node; everything else is text.
    const name = { cloneNode: () => name } as unknown as Node;
    assert.deepEqual(requestNodes('{app} asks for your approval', name), [name, ' asks for your approval']);
    assert.deepEqual(requestNodes('Bitte {app} genehmigen', name), ['Bitte ', name, ' genehmigen']);
    assert.deepEqual(requestNodes('veut votre accord', name), [name, ' veut votre accord']);
});

test('an unknown screen falls back to the first approval, never to nothing', () => {
    assert.equal(screenCopy('no-such-screen', 'X').heading, 'Approve X');
});

test('every screen fills its countdown', () => {
    assert.equal(screenCopy('busy', 'X', undefined, { time: '0:42' }).heading, 'Opening in 0:42');
    assert.equal(clock(42_000), '0:42');
    assert.equal(clock(120_000), '2:00');
    assert.equal(clock(-5), '0:00');
    assert.equal(clock(1), '0:01');
});

test('no screen word uses an em dash', () => {
    for (const id of ['new-version', 'platform', 'expired', 'invalid', 'first', 'spend', 'waiting', 'not-approved', 'unreachable',
        'restoring', 'busy', 'not-responding', 'signed-out', 'signed-in-again', 'update-needed', 'signin-unavailable']) {
        assert.ok(!JSON.stringify(screenCopy(id, 'X')).includes('—'), id);
    }
});

test('a screen names itself, and an unknown one is the first approval', () => {
    assert.equal(screenCopy('platform', 'X').id, 'platform');
    assert.equal(screenCopy('no-credits', 'Drive').heading, 'Not available right now');
    assert.match(screenCopy('no-credits', 'Drive').description, /nothing was charged to you/);
    assert.equal(screenCopy('__proto__', 'X').id, 'first');
});
