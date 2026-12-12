// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Whether the holder asked, on this device and a moment ago, to add another
 * device. Sending this wallet to a new device is only ever the holder's own
 * idea: a pairing code or link that reaches the wallet any other way (a link
 * in a message or on a web page, a code scanned for something else) sends
 * nothing, whoever made it.
 *
 * Kept in memory only, never stored: a wallet that restarts has forgotten
 * it, and the holder starts again from Devices.
 */

/** How long after "Add a device" a new device's code is taken. */
export const ADD_DEVICE_WINDOW_MS = 5 * 60 * 1000;

let startedAt = 0;

/** The holder chose "Add a device" on this device. */
export function startAddDevice(now: number = Date.now()): void {
    startedAt = now;
}

/** Whether the holder chose "Add a device" on this device within the window. */
export function addDeviceStarted(now: number = Date.now()): boolean {
    return startedAt > 0 && now >= startedAt && now - startedAt < ADD_DEVICE_WINDOW_MS;
}

/** Done, or given up: the next device needs "Add a device" again. */
export function endAddDevice(): void {
    startedAt = 0;
}
