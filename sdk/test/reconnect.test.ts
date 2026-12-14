// reconnect(): the same channel object only, and never a weaker transport.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { AuthFrame } from '../src/client/auth-frame';
import { Channel } from '../src/client/app-channel';
import { ConnectError } from '../src/client/types';

const HOST = 'app.example.test';

function sealedChannel(): Channel {
    const ch = new Channel(HOST);
    ch.use({ kind: 'sealed' } as never);
    ch.setState('signed-out', { needs: 'sign-in', reason: 'signed-out' });
    return ch;
}

/** An AuthFrame with its frame stood in: connect() signs in with `method`, app() returns `appResult`. */
function frame(ch: Channel | undefined, method: 'wallet' | 'passkey', appResult: () => Channel) {
    const f = Object.create(AuthFrame.prototype) as AuthFrame & Record<string, unknown>;
    let appCalls = 0;
    Object.assign(f, {
        destroyed: false,
        current: null,
        channels: new Map(ch ? [[HOST, ch]] : []),
        connect: async () => { f.current = { method, token: 't', expiresAt: 0 }; return f.current; },
        app: async () => { appCalls++; return appResult(); },
    });
    return { f, appCalls: () => appCalls };
}

test('a sealed channel comes back the same object, sealed', async () => {
    const ch = sealedChannel();
    const { f } = frame(ch, 'wallet', () => { ch.use({ kind: 'sealed' } as never); return ch; });
    assert.equal(await f.reconnect(HOST), ch);
});

test('a passkey sign-in never turns a sealed channel direct: refused before app()', async () => {
    const ch = sealedChannel();
    const { f, appCalls } = frame(ch, 'passkey', () => { ch.use({ kind: 'direct' } as never); return ch; });
    await assert.rejects(f.reconnect(HOST), (e: unknown) => e instanceof ConnectError && /sealed/.test(e.message));
    assert.equal(appCalls(), 0, 'the channel the page holds was not touched');
    assert.equal(ch.state, 'signed-out');
});

test('another object or a direct transport coming back is refused', async () => {
    const ch = sealedChannel();
    const other = new Channel(HOST);
    other.use({ kind: 'sealed' } as never);
    await assert.rejects(frame(ch, 'wallet', () => other).f.reconnect(HOST), /another object/);
    const ch2 = sealedChannel();
    await assert.rejects(frame(ch2, 'wallet', () => { ch2.use({ kind: 'direct' } as never); return ch2; }).f.reconnect(HOST), /come back direct/);
});
