// A channel always tells the page when its transport changes, even when it
// was already 'ok'. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Channel } from '../src/client/app-channel';

const transport = (kind: 'sealed' | 'direct') => ({
    kind,
    request: async () => { throw new Error('unused'); },
    stream: async () => { throw new Error('unused'); },
    openWebSocket: () => { throw new Error('unused'); },
}) as never;

test('a change of transport on an ok channel is reported', () => {
    const ch = new Channel('app.example.test');
    const seen: string[] = [];
    ch.onState((s) => seen.push(`${s}:${ch.transport}`));
    ch.use(transport('sealed'));
    ch.use(transport('sealed'));
    ch.use(transport('direct'));
    assert.deepEqual(seen, ['ok:sealed', 'ok:direct']);
});
