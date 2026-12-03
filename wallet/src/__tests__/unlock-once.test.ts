// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One Face ID for a sign-in that opens the wallet: the sign-in waits for the
 * unlock, whose Face ID then covers its signature. Since that signature shows
 * nothing, the wallet must know to ask "Sign in?" itself.
 */

import { asksFirst, signInOrRegister } from '@/services/connect-flow';
import { useAppLockStore, whenUnlocked } from '@/stores/app-lock';
import * as NativeKeys from '../../modules/native-keys/src/index';
import { signsSilently } from '../../modules/native-keys/src/signing-window';

const mockSign = jest.fn(async () => '{"signature":"s"}');
const mockVerify = jest.fn(async () => true);
jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('expo-modules-core', () => ({
    requireNativeModule: () => ({ sign: () => mockSign(), authenticateForSigning: () => mockVerify() }),
}));

beforeEach(() => jest.useFakeTimers({ now: 1_800_000_000_000 }));
afterEach(() => {
    useAppLockStore.getState().endPushWait();
    jest.useRealTimers();
});

describe('whenUnlocked', () => {
    const settled = async (p: Promise<void>) => {
        let done = false;
        void p.then(() => {
            done = true;
        });
        await jest.advanceTimersByTimeAsync(1);
        return () => done;
    };

    it('goes on at once when the wallet is open', async () => {
        useAppLockStore.getState().unlock();
        expect((await settled(whenUnlocked()))()).toBe(true);
    });

    it('waits behind a closed lock, however long, until it opens', async () => {
        useAppLockStore.getState().lock();
        const done = await settled(whenUnlocked());
        await jest.advanceTimersByTimeAsync(600_000);
        useAppLockStore.getState().wentToBackground(1);
        await jest.advanceTimersByTimeAsync(1);
        expect(done()).toBe(false);
        useAppLockStore.getState().unlock();
        await jest.advanceTimersByTimeAsync(1);
        expect(done()).toBe(true);
    });

    it('sees a lock that closes as the first screens mount', async () => {
        useAppLockStore.getState().unlock();
        const p = whenUnlocked();
        useAppLockStore.getState().lock();
        expect((await settled(p))()).toBe(false);
        useAppLockStore.getState().unlock();
        await p;
    });
});

// Whoever signs: the sign-in, a wallet attestation, a voucher, an ID check.
it.each([
    ['any signature', () => NativeKeys.sign('k', 'd')],
    ['the unlock', () => NativeKeys.authenticateForSigning('p', true)],
])('a signature may be silent for the minute after %s, and no longer', async (_name, open) => {
    jest.setSystemTime(Date.now() + 3_600_000 * (_name === 'the unlock' ? 2 : 1));
    expect(signsSilently()).toBe(false);
    await open();
    expect(signsSilently()).toBe(true);
    jest.setSystemTime(Date.now() + 60_000);
    expect(signsSilently()).toBe(true);
    jest.setSystemTime(Date.now() + 10_000);
    expect(signsSilently()).toBe(false);
});

it('a refused Face ID or signature opens nothing', async () => {
    jest.setSystemTime(Date.now() + 3_600_000 * 5);
    mockVerify.mockResolvedValueOnce(false);
    expect(await NativeKeys.authenticateForSigning('p')).toBe(false);
    mockSign.mockRejectedValueOnce(new Error('cancelled'));
    await expect(NativeKeys.sign('k', 'd')).rejects.toThrow('cancelled');
    expect(signsSilently()).toBe(false);
});

it.each([
    // fromPush, inGrace, silent, asks
    [true, true, true, true],
    [true, true, false, false],
    [true, false, true, true],
    [true, false, false, true],
    [false, true, true, true],
    [false, false, true, true],
    [false, true, false, false],
    [false, false, false, false],
])('when to ask "Sign in?" (push %s, grace %s, silent %s)', (fromPush, inGrace, silent, asks) => {
    expect(asksFirst({ fromPush, inGrace, silent })).toBe(asks);
});

describe('signInOrRegister', () => {
    const flow = () => ({ ask: jest.fn(), authenticate: jest.fn(async () => undefined), register: jest.fn(async () => undefined) });

    it.each([['a first sign-in', undefined], ['a known one', 'passkey']])('asks before %s, and signs nothing', async (_n, credential) => {
        const f = flow();
        await signInOrRegister({ credential, askFirst: true, ...f });
        expect(f.ask).toHaveBeenCalledTimes(1);
        expect(f.authenticate).not.toHaveBeenCalled();
        expect(f.register).not.toHaveBeenCalled();
    });

    it('on the yes, registers when there is no passkey and signs in when there is', async () => {
        const first = flow();
        await signInOrRegister({ credential: undefined, askFirst: false, ...first });
        expect(first.register).toHaveBeenCalledTimes(1);
        const known = flow();
        await signInOrRegister({ credential: 'passkey', askFirst: false, ...known });
        expect(known.authenticate).toHaveBeenCalledWith('passkey');
        expect(known.register).not.toHaveBeenCalled();
    });
});
