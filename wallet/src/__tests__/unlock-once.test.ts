// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One Face ID for a sign-in that opens the wallet: the sign-in waits for the
 * unlock, whose Face ID then covers its signature. Since that signature shows
 * nothing, the wallet must know to ask "Sign in?" itself.
 */

import { markVerified, signsSilently } from '@/services/app-lock';
import { useAppLockStore, whenUnlocked } from '@/stores/app-lock';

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

it('a signature may be silent for the minute after a Face ID, and no longer', () => {
    expect(signsSilently()).toBe(false);
    markVerified();
    expect(signsSilently()).toBe(true);
    jest.setSystemTime(Date.now() + 60_000);
    expect(signsSilently()).toBe(true);
    jest.setSystemTime(Date.now() + 10_000);
    expect(signsSilently()).toBe(false);
});
