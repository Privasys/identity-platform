// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The wallet's cryptography, in one place.
 *
 * Every hash, key agreement, signature and cipher the wallet uses in its own
 * code comes from here, and nowhere else imports a cryptography library. Today
 * each is the @noble implementation, unchanged. They move one by one to the
 * native module (modules/native-ratls, the Rust ra-tls-clients library on
 * aws-lc-rs), behind these same names, and XChaCha20-Poly1305 gives way to
 * AES-256-GCM through an intermediate version. The wallet uses one
 * cryptography library, aws-lc-rs.
 *
 * Keys held in the phone's secure hardware (passkeys, holder approval keys)
 * are not here: they never leave the hardware (modules/native-keys).
 */

import { bytesToHex, hexToBytes } from '@/utils/encoding';

export { sha256, sha512 } from '@noble/hashes/sha2.js';
export { hmac } from '@noble/hashes/hmac.js';
export { hkdf } from '@noble/hashes/hkdf.js';
export { ed25519, x25519 } from '@noble/curves/ed25519.js';
export { p256 } from '@noble/curves/nist.js';
export { mapHashToField } from '@noble/curves/abstract/modular.js';
export { xchacha20poly1305 } from '@noble/ciphers/chacha.js';

// ── X-Wing HPKE, through the native module ─────────────────────────────────
//
// The HPKE profile's one sealing suite: KEM X-Wing (ML-KEM-768 + X25519),
// HKDF-SHA256, AES-256-GCM, base mode, single shot. A sealed message is
// enc || ct (enc 1120 bytes). X-Wing private keys are short-lived by rule
// (one operation, one session, at most a day), and where a real use keeps
// them is designed and reviewed before that use: nothing calls these yet.

function native(request: Record<string, unknown>): Record<string, string> {
    // Loaded when first used, so this module stays importable where the
    // native module is not (tests, web).
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { cryptoCall } = require('../../modules/native-ratls/src/index') as {
        cryptoCall: (r: Record<string, unknown>) => Record<string, unknown>;
    };
    return cryptoCall(request) as Record<string, string>;
}

const h = (b: Uint8Array) => bytesToHex(b);

/** An X-Wing key the native module holds: its handle, public key and expiry. */
export interface XWingKey {
    handle: string;
    pk: Uint8Array;
    /** Unix seconds. */
    expiresAt: number;
}

export const xwing = {
    /**
     * A new key, held by the native module for `ttlSeconds` (at most a day).
     * `persist` keeps it on this device across restarts (Keychain, or a
     * Keystore-wrapped file outside backups); otherwise it lives in memory.
     * The private key never comes here.
     */
    newKey(ttlSeconds: number, persist: boolean): XWingKey {
        let r: { handle: string; pk: string; expires_at: number };
        if (persist) {
            // eslint-disable-next-line @typescript-eslint/no-require-imports
            const { cryptoNewPersistedKey } = require('../../modules/native-ratls/src/index') as {
                cryptoNewPersistedKey: (ttl: number) => { handle: string; pk: string; expires_at: number };
            };
            r = cryptoNewPersistedKey(ttlSeconds);
        } else {
            r = native({ op: 'xwing_key_new', ttl_s: ttlSeconds }) as unknown as typeof r;
        }
        return { handle: r.handle, pk: hexToBytes(r.pk), expiresAt: r.expires_at };
    },
    /**
     * A static key for the wallet's pushes, kept on this device until it is
     * forgotten (the one exception to the one-day life; HPKE profile section
     * 10). It opens only messages whose info is privasys-notify/v2.
     */
    newPushKey(): { handle: string; pk: Uint8Array } {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { cryptoNewStaticKey } = require('../../modules/native-ratls/src/index') as {
            cryptoNewStaticKey: (use: 'notify') => { handle: string; pk: string };
        };
        const r = cryptoNewStaticKey('notify');
        return { handle: r.handle, pk: hexToBytes(r.pk) };
    },
    /** Open enc || ct with a held key; throws when it does not open, or the key is gone. */
    open(handle: string, sealed: Uint8Array, info: Uint8Array, aad: Uint8Array): Uint8Array {
        return hexToBytes(native({ op: 'xwing_key_open', handle, sealed: h(sealed), info: h(info), aad: h(aad) }).pt);
    },
    /** Erase a held key now, its stored copy included. */
    forget(handle: string): void {
        native({ op: 'xwing_key_forget', handle });
    },
    /** Erase every expired key; at start-up and before relying on one. */
    sweep(): string[] {
        return (native({ op: 'xwing_key_sweep' }) as unknown as { removed: string[] }).removed;
    },
    /** At start-up: put the persisted keys back. Returns how many. */
    restore(): number {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { cryptoRestore } = require('../../modules/native-ratls/src/index') as { cryptoRestore: () => number };
        return cryptoRestore();
    },
    /** Seal to a public key: enc || ct. */
    seal(pk: Uint8Array, info: Uint8Array, aad: Uint8Array, pt: Uint8Array): Uint8Array {
        return hexToBytes(native({ op: 'xwing_seal', pk: h(pk), info: h(info), aad: h(aad), pt: h(pt) }).sealed);
    },
};
