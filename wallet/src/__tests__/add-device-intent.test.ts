// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import {
    ADD_DEVICE_WINDOW_MS,
    addDeviceStarted,
    endAddDevice,
    inviteAnswered,
    inviteOpened,
    pairingScanned,
    scannedPairing,
    startAddDevice,
} from '@/services/add-device-intent';

describe('the holder choosing "Add a device"', () => {
    beforeEach(() => endAddDevice());

    it('is not there until the holder chooses it', () => {
        expect(addDeviceStarted()).toBe(false);
    });

    it('lasts the window, then is gone', () => {
        startAddDevice(1_000_000);
        expect(addDeviceStarted(1_000_000)).toBe(true);
        expect(addDeviceStarted(1_000_000 + ADD_DEVICE_WINDOW_MS - 1)).toBe(true);
        expect(addDeviceStarted(1_000_000 + ADD_DEVICE_WINDOW_MS)).toBe(false);
        // A clock that went back does not stretch it.
        expect(addDeviceStarted(999_999)).toBe(false);
    });

    it('ends when the holder is done or gives up', () => {
        startAddDevice();
        endAddDevice();
        expect(addDeviceStarted()).toBe(false);
    });

    it('keeps a scanned code only inside a started "Add a device", and forgets it when that ends or starts again', () => {
        const link = { slot: 'slot', key: 'k' };
        pairingScanned(link);
        expect(scannedPairing()).toBeNull();
        startAddDevice(1_000_000);
        pairingScanned(link, 1_000_001);
        expect(scannedPairing(1_000_002)).toBe(link);
        expect(scannedPairing(1_000_000 + ADD_DEVICE_WINDOW_MS)).toBeNull();
        startAddDevice(2_000_000);
        expect(scannedPairing(2_000_001)).toBeNull();
        pairingScanned(link, 2_000_001);
        endAddDevice();
        expect(scannedPairing()).toBeNull();
    });
});

describe('a new device answering the code this device shows', () => {
    beforeEach(() => endAddDevice());
    const link = { slot: 'slot', key: 'k', v: 2 as const };

    it('opens no invite outside a started "Add a device"', () => {
        expect(inviteOpened('inv', 1_000_000)).toBe(false);
        expect(inviteAnswered('inv', link, 1_000_001)).toBe(false);
        expect(scannedPairing(1_000_002)).toBeNull();
    });

    it('takes the link only on the invite this device opened, inside the window', () => {
        startAddDevice(1_000_000);
        expect(inviteOpened('mine', 1_000_001)).toBe(true);
        // Another invite: dropped.
        expect(inviteAnswered('theirs', link, 1_000_002)).toBe(false);
        expect(scannedPairing(1_000_003)).toBeNull();
        // After the window: dropped.
        expect(inviteAnswered('mine', link, 1_000_000 + ADD_DEVICE_WINDOW_MS)).toBe(false);
        startAddDevice(2_000_000);
        // A new "Add a device" forgets the invite opened before it.
        expect(inviteAnswered('mine', link, 2_000_001)).toBe(false);
        inviteOpened('mine', 2_000_001);
        expect(inviteAnswered('mine', link, 2_000_002)).toBe(true);
        expect(scannedPairing(2_000_003)).toBe(link);
        endAddDevice();
        expect(inviteAnswered('mine', link)).toBe(false);
    });
});
