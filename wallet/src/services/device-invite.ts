// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The other way to add a device: the old device shows a code, and the new one
 * scans it. The old device (signed in, inside an "Add a device" the holder
 * started on it) opens an invite on privasys.id and shows it as a QR code;
 * the new device scans it and posts the pairing link its own QR code would
 * carry. The old device reads that link with the invite's read token and goes
 * on exactly as if its scanner had read it (services/add-device-intent): the
 * key-hash check, the code typed from the new device, Face ID, the send.
 *
 * Whoever sees the invite's QR code can post a link of their own first. The
 * code the holder types on the old device, read off the new device in their
 * hand, refuses it; and the new device shows its code only once its own post
 * was taken, so a refused one leaves nothing to type.
 */

import { inviteAnswered, inviteOpened } from '@/services/add-device-intent';
import { DeviceError } from '@/services/device-flows';
import { parsePairingLink, registrySession, type PairingLink } from '@/services/devices';
import { idpJson } from '@/services/idp-json';
import { ensurePrivasysSession } from '@/services/privasys-id';

const INVITE_POLL_MS = 2000;
const INVITE_ID = /^[A-Za-z0-9_-]{16,64}$/;

export interface PairingInvite {
    invite: string;
    readToken: string;
    expiresAt: number;
}

async function call<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T | null }> {
    try {
        return await idpJson<T>(path, init);
    } catch (e: any) {
        throw new DeviceError('network', e?.message ?? 'privasys.id could not be reached');
    }
}

/** What the old device's QR code carries. */
export function inviteLink(invite: string): string {
    return `privasys-wallet://pair-invite?i=${encodeURIComponent(invite)}`;
}

/** The invite a scanned code names, or null for any other code. */
export function parseInviteLink(text: string): string | null {
    const m = /^privasys-wallet:\/\/pair-invite\?i=([A-Za-z0-9_-]+)$/.exec(text.trim());
    return m && INVITE_ID.test(m[1]) ? m[1] : null;
}

// ---------------------------------------------------------------- the old device

/**
 * Open an invite for this account, inside a started "Add a device". Asks for
 * Face ID when no session is open. Opening another cancels this one.
 */
export async function openInvite(): Promise<PairingInvite> {
    const { sessionToken } = await ensurePrivasysSession();
    const res = await call<{ invite?: string; read_token?: string; expires_in?: number; error?: string }>('/devices/invite', {
        method: 'POST',
        headers: { Authorization: `Bearer wallet:${sessionToken}` },
    });
    const b = res.body;
    if (res.status !== 200 || !b?.invite || !b.read_token || !INVITE_ID.test(b.invite)) {
        throw new DeviceError('network', b?.error ?? `privasys.id did not open an invite (HTTP ${res.status})`);
    }
    if (!inviteOpened(b.invite)) throw new DeviceError('not-started', 'adding a device was not started on this device');
    return { invite: b.invite, readToken: b.read_token, expiresAt: Date.now() + (b.expires_in ?? 600) * 1000 };
}

/**
 * Wait for the new device's link. It counts as scanned only on this invite,
 * inside the "Add a device" that opened it; anything else is dropped and
 * null returned (services/add-device-intent).
 */
export async function waitForInvite(inv: PairingInvite, signal: { aborted: boolean }): Promise<PairingLink | null> {
    while (!signal.aborted && Date.now() < inv.expiresAt) {
        const res = await call<{ link?: string }>(`/devices/invite/${encodeURIComponent(inv.invite)}`, {
            headers: { 'X-Pairing-Token': inv.readToken },
        }).catch(() => null); // a missed read: the next one tries again
        if (signal.aborted) return null;
        if (res?.status === 404) throw new DeviceError('expired', 'the code on this device has expired');
        if (res?.status === 200) {
            const link = res.body?.link ? parsePairingLink(res.body.link) : null;
            // Only a version 2 link: the server takes nothing else, and this
            // device reads version 2.
            if (!link || link.v !== 2) throw new DeviceError('not-ours', 'the new device sent something that is not a pairing code');
            return inviteAnswered(inv.invite, link) ? link : null;
        }
        await new Promise((r) => setTimeout(r, INVITE_POLL_MS));
    }
    if (!signal.aborted) throw new DeviceError('expired', 'the code on this device has expired');
    return null;
}

/**
 * Close the invite: the screen was left, or the holder chose to scan instead.
 * Best effort, and only with a session already open: leaving a screen never
 * asks for Face ID, and privasys.id lets the invite expire anyway.
 */
export async function closeInvite(inv: PairingInvite): Promise<void> {
    const sessionToken = registrySession();
    if (!sessionToken) return;
    try {
        await idpJson(`/devices/invite/${encodeURIComponent(inv.invite)}`, {
            method: 'DELETE',
            headers: { Authorization: `Bearer wallet:${sessionToken}`, 'X-Pairing-Token': inv.readToken },
        });
    } catch {
        /* it expires on its own */
    }
}

// ---------------------------------------------------------------- the new device

/**
 * Give the old device this device's pairing link. Resolves only when
 * privasys.id took it; the new device shows its code only then. A used
 * invite, an expired one or any other answer throws, and no code is shown.
 */
export async function answerInvite(invite: string, link: string): Promise<void> {
    const res = await call<{ error?: string }>(`/devices/invite/${encodeURIComponent(invite)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ link }),
    });
    if (res.status === 200) return;
    if (res.status === 409) throw new DeviceError('used', 'that code was already used');
    if (res.status === 404) throw new DeviceError('expired', 'that code has expired');
    throw new DeviceError('network', res.body?.error ?? `privasys.id did not take the code (HTTP ${res.status})`);
}
