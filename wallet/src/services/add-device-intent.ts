// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Whether the holder asked, on this device and a moment ago, to add another
 * device, and which new device's code the wallet's own scanner read since.
 * Sending this wallet to a new device is only ever the holder's own idea, and
 * only to a code the holder scanned in the wallet: a pairing link that opens
 * the wallet from outside (a link in a message or on a web page, the phone's
 * Camera) sends nothing, whoever made it and whenever it arrives, and so does
 * a pairing code scanned without "Add a device".
 *
 * This is what stops someone who is not there: they would have to get the
 * holder to scan their code with the wallet itself, in a flow the holder
 * started. The code the holder then types (services/devices,
 * pairingCheckCode) does something else: it makes sure the code scanned is
 * the one on the device in the holder's hand, not one laid over it or shown
 * on someone else's screen. On its own it would not stop a remote attacker,
 * who can hand over a code with a link.
 *
 * The other way round, the holder shows a code here and the new device scans
 * it (services/device-invite): the new device's link then arrives on the
 * invite this device opened, and counts as scanned only on that invite and
 * inside the same window. Any other way it arrives, it sends nothing.
 *
 * Kept in memory only, never stored: a wallet that restarts has forgotten
 * it, and the holder starts again from Devices.
 */

import type { PairingLink } from '@/services/devices';

/** How long after "Add a device" a new device's code is taken. */
export const ADD_DEVICE_WINDOW_MS = 5 * 60 * 1000;

let startedAt = 0;
let scanned: PairingLink | null = null;
let invite: string | null = null;

/** The holder chose "Add a device" on this device. */
export function startAddDevice(now: number = Date.now()): void {
    startedAt = now;
    scanned = null;
    invite = null;
}

/** Whether the holder chose "Add a device" on this device within the window. */
export function addDeviceStarted(now: number = Date.now()): boolean {
    return startedAt > 0 && now >= startedAt && now - startedAt < ADD_DEVICE_WINDOW_MS;
}

/**
 * The wallet's own scanner read a new device's code. Kept only inside a
 * started "Add a device"; anywhere else it is dropped. Never called for a
 * link that opened the wallet from outside.
 */
export function pairingScanned(link: PairingLink, now: number = Date.now()): void {
    scanned = addDeviceStarted(now) ? link : null;
}

/**
 * This device opened an invite inside a started "Add a device". Returns false,
 * and keeps nothing, outside one.
 */
export function inviteOpened(id: string, now: number = Date.now()): boolean {
    invite = addDeviceStarted(now) ? id : null;
    return invite !== null;
}

/**
 * The new device's link arrived on an invite. Kept as scanned only when it is
 * the invite this device opened, inside the window; anything else is dropped.
 */
export function inviteAnswered(id: string, link: PairingLink, now: number = Date.now()): boolean {
    if (!addDeviceStarted(now) || invite === null || id !== invite) {
        scanned = null;
        return false;
    }
    scanned = link;
    return true;
}

/** The new device's code the scanner read inside "Add a device", or null. */
export function scannedPairing(now: number = Date.now()): PairingLink | null {
    return addDeviceStarted(now) ? scanned : null;
}

/** Done, or given up: the next device needs "Add a device" again. */
export function endAddDevice(): void {
    startedAt = 0;
    scanned = null;
    invite = null;
}
