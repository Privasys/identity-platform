// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * When the credential store's key is permanently lost ("reset"), every holder
 * key on this phone is deleted and every key this device registered is
 * deregistered at privasys.id (DELETE /wallet/holder-keys/device, which also
 * queues their revocation), before any new registration: revoke before
 * reissue. Offline at that moment, it stays pending (kept across launches) and
 * the next presentation does it first, or presents nothing.
 */

import { useAuthStore } from '@/stores/auth';
import * as SecureStore from '@/utils/storage';

import * as NativeKeys from '../../modules/native-keys/src/index';
import { openStore } from './credential-store';

const IDP_BASE_URL = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
/** Set while this device's registered holder keys are still to be deregistered. */
const PENDING_KEY = 'privasys.credentials.deregister-pending';

/** Whether a deregistration is still owed. */
export async function deregistrationPending(): Promise<boolean> {
    return (await SecureStore.getItemAsync(PENDING_KEY).catch(() => null)) === '1';
}

/**
 * Deregister this device's holder keys at privasys.id, when owed. True when
 * nothing is owed any more; false when it could not be done now (no session,
 * offline, refused), and it stays owed.
 */
export async function deregisterPending(sessionToken?: string): Promise<boolean> {
    if (!(await deregistrationPending())) return true;
    const token = sessionToken ?? useAuthStore.getState().privasysId?.sessionToken;
    if (!token) return false;
    try {
        const res = await fetch(`${IDP_BASE_URL}/wallet/holder-keys/device`, {
            method: 'DELETE',
            headers: { Authorization: `Bearer wallet:${token}` },
        });
        if (res.status !== 200) {
            console.warn(`[credential-reset] deregistration not done (${res.status}); it stays owed`);
            return false;
        }
        await SecureStore.deleteItemAsync(PENDING_KEY);
        return true;
    } catch {
        console.warn('[credential-reset] deregistration not done (offline); it stays owed');
        return false;
    }
}

/** The store was reset: delete every holder key here, and owe their deregistration. */
export async function onStoreReset(): Promise<void> {
    await SecureStore.setItemAsync(PENDING_KEY, '1');
    const n = await NativeKeys.deleteAllHolderKeys().catch(() => 0);
    console.warn(`[credential-reset] the credential store was reset: ${n} holder keys deleted`);
    await deregisterPending();
}

/** Open the store; a reset deletes the holder keys and owes their deregistration. */
export async function openStoreChecked(): Promise<'ready' | 'reset'> {
    const state = await openStore();
    if (state === 'reset') await onStoreReset();
    return state;
}

/** How long a wipe gives privasys.id to deregister this device's keys, at most. */
export const WIPE_DEREGISTER_TIMEOUT_MS = 3000;

/**
 * Wiping the wallet: a best-effort deregistration of this device's keys at
 * privasys.id when a wallet session exists (never longer than
 * WIPE_DEREGISTER_TIMEOUT_MS, never failing the wipe), then every holder key
 * on this phone and the owed flag. Keys a failed deregistration leaves at
 * privasys.id go when the device is removed or the account is.
 */
export async function clearCredentialResetLocalState(): Promise<void> {
    const token = useAuthStore.getState().privasysId?.sessionToken;
    if (token) {
        const abort = new AbortController();
        const timer = setTimeout(() => abort.abort(), WIPE_DEREGISTER_TIMEOUT_MS);
        try {
            await fetch(`${IDP_BASE_URL}/wallet/holder-keys/device`, {
                method: 'DELETE',
                headers: { Authorization: `Bearer wallet:${token}` },
                signal: abort.signal,
            });
        } catch {
            // Offline or too slow: the wipe goes on regardless.
        } finally {
            clearTimeout(timer);
        }
    }
    await NativeKeys.deleteAllHolderKeys().catch(() => 0);
    await SecureStore.deleteItemAsync(PENDING_KEY).catch(() => undefined);
}
