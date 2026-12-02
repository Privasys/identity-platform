// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Whether the wallet is locked right now (services/app-lock). Not persisted:
 * every start begins locked when the lock is on, so there is nothing to keep.
 */

import { create } from 'zustand';

/** The longest the lock waits for a tapped push to open its screen. */
export const PUSH_WAIT_MS = 4000;
/**
 * On a return, how long the lock leaves for a tap to arrive: the response to
 * a tapped push comes just after the app turns active.
 */
export const PUSH_LAND_MS = 350;

let pushTimer: ReturnType<typeof setTimeout> | undefined;

interface AppLockState {
    locked: boolean;
    /** When the wallet last went to the background, or null. */
    backgroundAt: number | null;
    lock: () => void;
    /** A fresh Face ID anywhere in the wallet is also an unlock. */
    unlock: () => void;
    /** Record when the wallet went to the background; null once it is back. */
    wentToBackground: (at: number | null) => void;
    /**
     * The one wait for a tapped push: until when a push may be on its way to a
     * screen that opens without the unlock (services/app-lock lockExempt), or
     * null. While it runs, the lock does not ask for Face ID, or the holder
     * would look once to unlock and again to approve. It is recorded at start
     * (the push that launched the wallet is still to be looked for), on a
     * return to a locked wallet (a tap's response is still to arrive), and by
     * the push router for a push that opens such a screen. It ends when that
     * screen is up, when the push router finds no such push at start, or when
     * its time runs out.
     */
    pushWaitUntil: number | null;
    /** Wait for a push for `ms` from now, or longer if a wait already runs further. */
    waitForPush: (ms?: number) => void;
    endPushWait: () => void;
}

export const useAppLockStore = create<AppLockState>((set, get) => ({
    locked: false,
    backgroundAt: null,
    lock: () => set({ locked: true }),
    unlock: () => set({ locked: false }),
    wentToBackground: (at) => set({ backgroundAt: at }),
    pushWaitUntil: null,
    waitForPush: (ms = PUSH_WAIT_MS) => {
        const now = Date.now();
        const until = Math.max(get().pushWaitUntil ?? now, now + ms);
        clearTimeout(pushTimer);
        pushTimer = setTimeout(() => get().endPushWait(), until - now);
        set({ pushWaitUntil: until });
    },
    endPushWait: () => {
        clearTimeout(pushTimer);
        pushTimer = undefined;
        if (get().pushWaitUntil != null) set({ pushWaitUntil: null });
    },
}));

/**
 * Resolves once the wallet is open. What a link or a push starts by itself
 * waits here: behind a closed lock it would ask for a second Face ID over the
 * unlock's, and act for someone who has not been verified.
 */
export async function whenUnlocked(): Promise<void> {
    // At start the lock closes as the first screens mount: let it.
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    if (!useAppLockStore.getState().locked) return;
    await new Promise<void>((resolve) => {
        const stop = useAppLockStore.subscribe((s) => {
            if (s.locked) return;
            stop();
            resolve();
        });
    });
}

/**
 * The wait for the push that launched the wallet starts as the wallet loads:
 * before the push router has looked for it (services/push-router
 * startPushHandling), which ends it, and before the lock screen can ask.
 * Started any later, it could begin after the look-up had already ended it,
 * and then ran its full time before Face ID was asked.
 */
useAppLockStore.getState().waitForPush();
