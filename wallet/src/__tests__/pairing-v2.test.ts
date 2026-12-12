// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pairing v2 (X-Wing), the wallet's side: a link names one version and the
 * SHA-256 of the new phone's key, the key fetched from the slot must match it,
 * the transfer is bound to the slot and the key, and the six digits depend on
 * the encapsulation. X-Wing itself runs in the native module (checked against
 * the profile's vector in ra-tls-clients); here a stand-in checks that the
 * wallet hands it the right label, associated data and handle.
 */

jest.mock('expo-crypto', () => ({
    getRandomBytes: (n: number) => new Uint8Array(require('crypto').randomBytes(n)),
}));
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));
jest.mock('@/services/kyc', () => ({ loadKycRecords: async () => [], saveKycRecord: async () => undefined, scrubRetiredArtefacts: async () => undefined }));
jest.mock('@/services/website-passkeys', () => ({ syncedWebsitePasskeys: async () => [], importSyncedWebsitePasskeys: async () => 0 }));
jest.mock('expo-device', () => ({ modelName: 'Test Phone' }));
jest.mock('@/services/sovereign', () => ({
    ensureDataRoot: jest.fn(async () => new Uint8Array(32).fill(9)),
    peekDataRoot: jest.fn(async () => new Uint8Array(32).fill(9)),
}));

// A stand-in for the native X-Wing: enc starts with SHA-256(pk), and the
// "ciphertext" records the label and associated data, which open checks.
const mockKeys = new Map<string, Uint8Array>();
jest.mock('@/services/crypto', () => {
    const actual = jest.requireActual('@/services/crypto');
    const nodeCrypto = require('crypto');
    const enc = (pk: Uint8Array) => {
        const e = new Uint8Array(1120);
        e.set(actual.sha256(pk), 0);
        e.set(nodeCrypto.randomBytes(1088), 32);
        return e;
    };
    const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
    return {
        ...actual,
        xwing: {
            newKey: (ttl: number) => {
                const pk = new Uint8Array(nodeCrypto.randomBytes(1216));
                const handle = nodeCrypto.randomBytes(16).toString('hex');
                mockKeys.set(handle, pk);
                return { handle, pk, expiresAt: Math.floor(Date.now() / 1000) + ttl };
            },
            seal: (pk: Uint8Array, info: Uint8Array, aad: Uint8Array, pt: Uint8Array) => {
                const ct = new TextEncoder().encode(JSON.stringify({ info: hex(info), aad: hex(aad), pt: hex(pt) }));
                const out = new Uint8Array(1120 + ct.length);
                out.set(enc(pk), 0);
                out.set(ct, 1120);
                return out;
            },
            open: (handle: string, sealed: Uint8Array, info: Uint8Array, aad: Uint8Array) => {
                const pk = mockKeys.get(handle);
                if (!pk) throw new Error('unknown or expired key');
                if (hex(sealed.slice(0, 32)) !== hex(actual.sha256(pk))) throw new Error('not sealed to this key');
                const body = JSON.parse(new TextDecoder().decode(sealed.slice(1120)));
                if (body.info !== hex(info) || body.aad !== hex(aad)) throw new Error('decryption failed');
                return new Uint8Array(Buffer.from(body.pt, 'hex'));
            },
            forget: (handle: string) => void mockKeys.delete(handle),
        },
    };
});

import { sha256, xwing } from '@/services/crypto';
import {
    XWING_ENC_LEN,
    keyMatchesHash,
    openTransferV2,
    pairingCodeV2,
    pairingFromParams,
    pairingLink,
    pairingParams,
    parsePairingLink,
    sealTransferV2,
} from '@/services/devices';
import { bytesToBase64url } from '@/utils/encoding';

const SLOT = 'slot-slot-slot-slot-slot-slot-12';
const HOLDER = { approvalKey: 'A'.repeat(87), receiveKey: 'B'.repeat(87) };

describe('pairing v2 links', () => {
    const hash = bytesToBase64url(new Uint8Array(32).fill(3));

    it('carry the slot and the full SHA-256 of the key, and parse back as version 2', () => {
        const link = pairingLink(SLOT, hash, HOLDER, 2);
        expect(link).toContain('v=2');
        expect(link).toContain(`h=${hash}`);
        expect(link).not.toContain('k=');
        expect(parsePairingLink(link)).toEqual({ slot: SLOT, key: hash, v: 2, holderKeys: HOLDER });
    });

    it('name one version only', () => {
        // A v2 link with a v1 key, a v1 link with a hash, an unknown version.
        expect(parsePairingLink(`privasys-wallet://pair?v=2&s=${SLOT}&k=${hash}`)).toBeNull();
        expect(parsePairingLink(`privasys-wallet://pair?v=2&s=${SLOT}&h=${hash}&k=${hash}`)).toBeNull();
        expect(parsePairingLink(`privasys-wallet://pair?s=${SLOT}&h=${hash}`)).toBeNull();
        expect(parsePairingLink(`privasys-wallet://pair?s=${SLOT}&k=${hash}&h=${hash}`)).toBeNull();
        expect(parsePairingLink(`privasys-wallet://pair?v=3&s=${SLOT}&h=${hash}`)).toBeNull();
        // A truncated hash.
        expect(parsePairingLink(`privasys-wallet://pair?v=2&s=${SLOT}&h=${hash.slice(0, 20)}`)).toBeNull();
    });

    it('keep their version through the screens they pass', () => {
        const v2 = parsePairingLink(pairingLink(SLOT, hash, HOLDER, 2))!;
        expect(pairingFromParams(pairingParams(v2))).toEqual(v2);
        const v1 = parsePairingLink(pairingLink(SLOT, hash))!;
        expect(pairingParams(v1)).not.toHaveProperty('v');
        expect(pairingFromParams(pairingParams(v1))).toEqual(v1);
    });
});

describe('pairing v2 keys and transfers', () => {
    it("accept the slot's key only when its hash is the one in the code", () => {
        const { pk } = xwing.newKey(900, false);
        const hash = bytesToBase64url(sha256(pk));
        expect(keyMatchesHash(pk, hash)).toBe(true);
        const swapped = pk.slice();
        swapped[5] ^= 1;
        expect(keyMatchesHash(swapped, hash)).toBe(false);
        expect(keyMatchesHash(pk.slice(0, 1215), hash)).toBe(false);
        expect(keyMatchesHash(pk, bytesToBase64url(sha256(swapped)))).toBe(false);
    });

    it('open on the new phone for the slot they were sealed for, with the same six digits on both', () => {
        const key = xwing.newKey(900, false);
        const payload = { v: 1, seed: 's', from: 'Old phone' };
        const sealed = sealTransferV2(SLOT, key.pk, payload);
        expect(openTransferV2(key.handle, SLOT, key.pk, sealed)).toEqual(payload);
        // Another slot is other associated data: it does not open.
        expect(() => openTransferV2(key.handle, SLOT.replace('12', '13'), key.pk, sealed)).toThrow();
        // A forgotten key opens nothing.
        xwing.forget(key.handle);
        expect(() => openTransferV2(key.handle, SLOT, key.pk, sealed)).toThrow();

        const enc = sealed.slice(0, XWING_ENC_LEN);
        const code = pairingCodeV2(key.pk, enc);
        expect(code).toMatch(/^\d{3} \d{3}$/);
        expect(pairingCodeV2(key.pk, enc)).toBe(code);
    });

    it('give six digits that change with the encapsulation and the key', () => {
        const key = xwing.newKey(900, false);
        const codes = new Set<string>();
        for (let i = 0; i < 20; i++) codes.add(pairingCodeV2(key.pk, sealTransferV2(SLOT, key.pk, {}).slice(0, XWING_ENC_LEN)));
        expect(codes.size).toBeGreaterThan(15);
        const enc = sealTransferV2(SLOT, key.pk, {}).slice(0, XWING_ENC_LEN);
        expect(pairingCodeV2(xwing.newKey(900, false).pk, enc)).not.toBe(pairingCodeV2(key.pk, enc));
    });
});
