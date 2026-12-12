// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { ADD_DEVICE_WINDOW_MS, addDeviceStarted, endAddDevice, startAddDevice } from '@/services/add-device-intent';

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
});
