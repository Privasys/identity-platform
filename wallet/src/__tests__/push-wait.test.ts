// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The lock's one wait for a tapped push: recorded, extended, ended by the
 * screen or the push router, and over by itself when its time runs out.
 */

import { PUSH_LAND_MS, PUSH_WAIT_MS, useAppLockStore } from '../stores/app-lock';

const waiting = () => useAppLockStore.getState().pushWaitUntil != null;

beforeEach(() => {
    jest.useFakeTimers();
    jest.setSystemTime(1_000_000);
    useAppLockStore.getState().endPushWait();
});

afterEach(() => {
    useAppLockStore.getState().endPushWait();
    jest.useRealTimers();
});

it('does not wait until a wait is recorded', () => {
    expect(waiting()).toBe(false);
});

it('waits for the whole window, and is over at its end', () => {
    useAppLockStore.getState().waitForPush();
    expect(useAppLockStore.getState().pushWaitUntil).toBe(1_000_000 + PUSH_WAIT_MS);
    jest.advanceTimersByTime(PUSH_WAIT_MS - 1);
    expect(waiting()).toBe(true);
    jest.advanceTimersByTime(1);
    expect(waiting()).toBe(false);
});

it('ends at once when the screen is up or no push is coming', () => {
    useAppLockStore.getState().waitForPush();
    useAppLockStore.getState().endPushWait();
    expect(waiting()).toBe(false);
    // The ended wait's timer is gone with it: a new wait runs its full time.
    jest.advanceTimersByTime(1000);
    useAppLockStore.getState().waitForPush();
    jest.advanceTimersByTime(PUSH_WAIT_MS - 1);
    expect(waiting()).toBe(true);
});

it('on a return, leaves only a moment for a tap to arrive', () => {
    useAppLockStore.getState().waitForPush(PUSH_LAND_MS);
    jest.advanceTimersByTime(PUSH_LAND_MS - 1);
    expect(waiting()).toBe(true);
    jest.advanceTimersByTime(1);
    expect(waiting()).toBe(false);
});

it('a tap arriving in that moment waits the whole window from the tap', () => {
    useAppLockStore.getState().waitForPush(PUSH_LAND_MS);
    jest.advanceTimersByTime(100);
    useAppLockStore.getState().waitForPush();
    jest.advanceTimersByTime(PUSH_WAIT_MS - 1);
    expect(waiting()).toBe(true);
    jest.advanceTimersByTime(1);
    expect(waiting()).toBe(false);
});

it('a shorter wait never cuts a longer one short', () => {
    useAppLockStore.getState().waitForPush();
    jest.advanceTimersByTime(1000);
    useAppLockStore.getState().waitForPush(PUSH_LAND_MS);
    jest.advanceTimersByTime(PUSH_WAIT_MS - 1000 - 1);
    expect(waiting()).toBe(true);
    jest.advanceTimersByTime(1);
    expect(waiting()).toBe(false);
});

it('is already waiting for the launching push when the wallet loads, so the look-up can end it', () => {
    jest.isolateModules(() => {
        const fresh = require('../stores/app-lock') as typeof import('../stores/app-lock');
        expect(fresh.useAppLockStore.getState().pushWaitUntil).not.toBeNull();
        // The look-up finds no push that opens a screen without the unlock.
        fresh.useAppLockStore.getState().endPushWait();
        expect(fresh.useAppLockStore.getState().pushWaitUntil).toBeNull();
    });
});
