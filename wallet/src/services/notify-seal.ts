// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Sealed app-notification payloads.
 *
 * App notifications (Drive share requests/decisions) carry their payload
 * through Expo/APNs/FCM as a sealed envelope so no attributes or content
 * ever transit third-party push infrastructure in the clear. Each account the
 * wallet holds has an X25519 keypair; its public key is registered with the
 * IdP alongside the Expo push token, and the IdP seals each payload:
 *
 *   sealed = base64url( eph_pub(32) || nonce(24) || ct )
 *   key    = HKDF-SHA256( X25519(eph, wallet_pub), info="privasys-notify-v1" )
 *   AEAD   = XChaCha20-Poly1305, AAD = the notification type
 *
 * Mirrored by the IdP's sealToWallet (internal/admin/notify.go) and its
 * round-trip test.
 *
 * Every key is derived from the seed, the main account's and each service
 * identity's alike:
 *
 *   sk = HKDF-SHA256(seed, info = "privasys-notify-identity/v1" ‖ 0 ‖ input, 32)   (X25519)
 *
 * where the input is the identity's privasys.id user id, and nothing at all
 * for the main account (see mainAccountSealSecret).
 *
 * One key shared by every identity on a phone would be a value the IdP could
 * group them by. Derived keys are unrelated to each other, nothing secret is
 * stored on the phone, and every key comes back with the seed after a
 * reinstall or a recovery. A push does not say which key sealed it (that
 * would itself be a per-identity marker visible to Apple and Google), so the
 * wallet tries the main account's key, then each identity's.
 */

import { hkdf, sha256, x25519, xchacha20poly1305 } from '@/services/crypto';
import { IDP_HOST, serverIdOf } from '@/services/identities';
import { useAuthStore } from '@/stores/auth';
import { useProfileStore } from '@/stores/profile';
import { base64urlToBytes as b64urlDecode, bytesToBase64url as b64urlEncode, hexToBytes } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

const INFO = 'privasys-notify-v1';

/** Where a random main-account sealing key was kept before the key was
 *  derived from the seed. Nothing reads it; it is deleted at start-up and by a
 *  wipe so the private key does not outlive its use. */
const RETIRED_KEY_STORE = 'v1-notify-seal-key';

/** Delete the retired random sealing key, if this phone still holds one. */
export async function forgetRetiredSealKey(): Promise<void> {
    await SecureStore.deleteItemAsync(RETIRED_KEY_STORE);
}

const IDENTITY_INFO = 'privasys-notify-identity/v1';

/** HKDF-SHA256(seed, info = IDENTITY_INFO ‖ 0 ‖ input, 32). */
function sealSecret(seedHex: string, input: string): Uint8Array {
    const label = new TextEncoder().encode(IDENTITY_INFO);
    const id = new TextEncoder().encode(input);
    const info = new Uint8Array(label.length + 1 + id.length);
    info.set(label, 0);
    info.set(id, label.length + 1);
    return hkdf(sha256, hexToBytes(seedHex), undefined, info, 32);
}

/** The sealing secret of one identity. Throws on an empty id, which is the
 *  main account's input. Exported for tests. */
export function identitySealSecret(seedHex: string, userId: string): Uint8Array {
    if (!userId) throw new Error('an identity seals to its user id');
    return sealSecret(seedHex, userId);
}

/**
 * The main account's sealing secret: the identities' derivation with an empty
 * input, so the info is the label and its 0 separator alone.
 *
 * An identity's input is its privasys.id user id, and a user id is never
 * empty: privasys.id issues one whenever a registration names none, a WebAuthn
 * user handle is at least one byte, and an empty id derives no identity key
 * here (identitySealSecret refuses it). Every identity's info is therefore
 * longer than the main account's, so no identity can derive the main
 * account's key, whatever its handle. Exported for tests.
 */
export function mainAccountSealSecret(seedHex: string): Uint8Array {
    return sealSecret(seedHex, '');
}

/** The base64url public key of a secret derived from the seed, or '' without one. */
function pubOf(secret: (seedHex: string) => Uint8Array): string {
    const seed = useProfileStore.getState().profile?.pairwiseSeed;
    if (!seed) return '';
    try {
        return b64urlEncode(x25519.getPublicKey(secret(seed)));
    } catch {
        return '';
    }
}

/**
 * The public sealing key to register with this identity's push target, or ''
 * (which keeps whatever the IdP has) when there is no seed or no id.
 */
export function identitySealPub(userId: string | undefined): string {
    if (!userId) return '';
    return pubOf((seed) => identitySealSecret(seed, userId));
}

/**
 * The public sealing key to register with the main account's push target, or
 * '' (which keeps whatever the IdP has) when there is no seed.
 */
export function mainAccountSealPub(): string {
    return pubOf(mainAccountSealSecret);
}

/** The main account's key, then every identity key this phone can derive,
 *  each with the id it belongs to ('' for the main account). */
function candidates(): { key: Uint8Array; userId: string }[] {
    const seed = useProfileStore.getState().profile?.pairwiseSeed;
    if (!seed) return [];
    const keys: { key: Uint8Array; userId: string }[] = [];
    try {
        keys.push({ key: mainAccountSealSecret(seed), userId: '' });
    } catch {
        /* a malformed seed opens nothing */
    }
    const seen = new Set<string>();
    for (const c of useAuthStore.getState().credentials) {
        if (c.origin !== IDP_HOST || !c.userHandle) continue;
        const id = serverIdOf(c);
        if (seen.has(id)) continue;
        seen.add(id);
        try {
            keys.push({ key: identitySealSecret(seed, id), userId: id });
        } catch {
            /* a malformed seed opens nothing */
        }
    }
    return keys;
}

/** Open a sealed notification payload. Returns the parsed JSON object,
 *  or null when the envelope is malformed or sealed to no key this phone
 *  can derive. */
export async function openSealedNotification(
    sealed: string,
    type: string
): Promise<Record<string, unknown> | null> {
    return (await openSealedNotificationAs(sealed, type))?.payload ?? null;
}

/** As openSealedNotification, with the id whose key opened it ('' for the
 *  main account): the identity the notification is for. */
export async function openSealedNotificationAs(
    sealed: string,
    type: string
): Promise<{ payload: Record<string, unknown>; userId: string } | null> {
    try {
        const raw = b64urlDecode(sealed);
        if (raw.length < 32 + 24 + 16) return null;
        const ephPub = raw.slice(0, 32);
        const nonce = raw.slice(32, 56);
        const ct = raw.slice(56);
        const aad = new TextEncoder().encode(type);
        for (const c of candidates()) {
            try {
                const shared = x25519.getSharedSecret(c.key, ephPub);
                const key = hkdf(sha256, shared, undefined, new TextEncoder().encode(INFO), 32);
                const pt = xchacha20poly1305(key, nonce, aad).decrypt(ct);
                return { payload: JSON.parse(new TextDecoder().decode(pt)) as Record<string, unknown>, userId: c.userId };
            } catch {
                /* not this key; the AEAD tag says so */
            }
        }
        console.warn('[notify-seal] no key on this phone opens the notification');
        return null;
    } catch (e) {
        console.warn('[notify-seal] open failed', e);
        return null;
    }
}
