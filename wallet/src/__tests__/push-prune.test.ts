// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * This phone dropping privasys.id's registrations of its token for identities
 * it no longer holds.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { createHash } from 'crypto';

import { base64urlToBytes, bytesToBase64url } from '../utils/encoding';

const mockSecret = bytesToBase64url(new Uint8Array(32).fill(9));
jest.mock('../services/devices', () => {
    const { bytesToBase64url: b64 } = jest.requireActual('../utils/encoding');
    return {
        ensureDevice: jest.fn(async () => ({ id: 'device', secret: mockSecret })),
        // As the real one: a 32-hex slot id is registered base64url-encoded.
        mainAccountUserId: (slot: string) => (/^[0-9a-f]{32}$/.test(slot) ? b64(new TextEncoder().encode(slot)) : slot),
    };
});
jest.mock('expo-crypto', () => ({
    getRandomBytes: jest.fn((n: number) => new Uint8Array(n)),
}));
const mockStore = new Map<string, string>();
jest.mock('../utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStore.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStore.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStore.delete(k)),
}));

import { clearPushBindLocalState } from '../services/push-bind';
import { handlesToDrop, heldUserIds, pruneOwnRegistrations, registrationHandle, whileAddingIdentities } from '../services/push-prune';
import { setPushToken } from '../services/push-token';
import { useAuthStore, type Credential } from '../stores/auth';

const TOKEN = 'ExponentPushToken[phone]';
const SLOT = '0123456789abcdef0123456789abcdef';
const MAIN = bytesToBase64url(new TextEncoder().encode(SLOT));
const IDENTITY = 'identity-on-privasys-id-0001';

const sha256hex = (s: string) => createHash('sha256').update(s).digest('hex');
const utf8 = (s: string) => new TextEncoder().encode(s);

function cred(over: Partial<Credential>): Credential {
    return {
        credentialId: Math.random().toString(36).slice(2),
        rpId: 'privasys.id',
        origin: 'privasys.id',
        keyAlias: 'k',
        userHandle: '',
        userName: '',
        registeredAt: 0,
        ...over,
    };
}

let calls: { url: string; body: any }[] = [];
let listAnswer: { status: number; body?: unknown } = { status: 200, body: { handles: [] } };
let dropStatus = 200;
let onList: (() => void) | null = null;

beforeEach(() => {
    clearPushBindLocalState();
    mockStore.clear();
    setPushToken(TOKEN);
    calls = [];
    dropStatus = 200;
    onList = null;
    useAuthStore.setState({
        privasysId: { userId: SLOT, sessionToken: '', sessionExpiresAt: 0, credentialId: 'c', keyAlias: 'k' },
        credentials: [
            // An identity at privasys.id, its handle double-encoded as the wallet stores it.
            cred({ userHandle: bytesToBase64url(utf8(IDENTITY)) }),
            // A passkey for another service: not a privasys.id identity.
            cred({ rpId: 'app.example', origin: 'app.example', userHandle: 'someone-at-the-app' }),
        ],
    });
    (global as any).fetch = jest.fn(async (url: string, init: { body: string }) => {
        const body = JSON.parse(init.body);
        calls.push({ url, body });
        if (url.endsWith('/push-token/registrations')) {
            onList?.();
            return { ok: listAnswer.status === 200, status: listAnswer.status, json: async () => listAnswer.body };
        }
        return { ok: dropStatus === 200, status: dropStatus, json: async () => ({}) };
    });
});

const drops = () => calls.filter((c) => c.url.endsWith('/push-token/drop'));
const foreignA = sha256hex(`${TOKEN}\u0000gone-identity-aaaa`);
const foreignB = sha256hex(`${TOKEN}\u0000gone-identity-bbbb`);

describe('the handle', () => {
    it('is SHA-256 of token, NUL, user id, in lower-case hex, as privasys.id computes it', () => {
        // The same vector is checked by the IdP (pushprune_test.go).
        expect(registrationHandle('ExponentPushToken[vector]', 'user-0001-abcdefgh')).toBe(
            'ce47a5594d20c97669513121ebbeb09bf4505f17240cc23e8c8d12f6f2fb10c0',
        );
    });
});

describe('the identities this phone holds', () => {
    it('are the main account and the privasys.id identities, named as privasys.id names them', () => {
        expect(heldUserIds().sort()).toEqual([IDENTITY, MAIN].sort());
    });
});

describe('a run', () => {
    it('drops only the registrations of identities this phone does not hold, signed over exactly what it sends', async () => {
        listAnswer = {
            status: 200,
            body: { handles: [foreignB, sha256hex(`${TOKEN}\u0000${MAIN}`), foreignA, sha256hex(`${TOKEN}\u0000${IDENTITY}`)].sort() },
        };
        expect(await pruneOwnRegistrations(true)).toBe('dropped');
        const list = calls[0]!;
        expect(list.body.push_token).toBe(TOKEN);
        expect(
            ed25519.verify(base64urlToBytes(list.body.sig), utf8(`privasys-push-registrations/v1\n${TOKEN}\n${list.body.issued_at}`), base64urlToBytes(list.body.bind_pub)),
        ).toBe(true);
        const [drop] = drops();
        expect(drop!.body.handles).toEqual([foreignA, foreignB].sort());
        expect(
            ed25519.verify(
                base64urlToBytes(drop!.body.sig),
                utf8(`privasys-push-drop/v1\n${TOKEN}\n${drop!.body.issued_at}\n${drop!.body.handles.join(',')}`),
                base64urlToBytes(drop!.body.bind_pub),
            ),
        ).toBe(true);
        // No identity id is ever sent.
        expect(JSON.stringify(calls)).not.toContain(IDENTITY);
        expect(JSON.stringify(calls)).not.toContain(MAIN);
    });

    it('drops nothing at all when none of its own handles is listed (a mismatched id format)', async () => {
        // privasys.id named the main account by its raw slot id, not as the
        // wallet does: every handle would look foreign.
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${SLOT}`), foreignA].sort() } };
        expect(await pruneOwnRegistrations(true)).toBe('nothing');
        expect(drops()).toHaveLength(0);
        expect(handlesToDrop([foreignA, foreignB], TOKEN, [MAIN, IDENTITY])).toBeNull();
    });

    it('sends no drop when every registration is its own', async () => {
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${MAIN}`)] } };
        expect(await pruneOwnRegistrations(true)).toBe('nothing');
        expect(drops()).toHaveLength(0);
    });

    it('waits quietly while the token is not bound', async () => {
        listAnswer = { status: 403, body: { error: 'not allowed' } };
        expect(await pruneOwnRegistrations(true)).toBe('skipped');
        expect(drops()).toHaveLength(0);
    });

    it('ignores handles that are not 64 lower-case hex characters', async () => {
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${MAIN}`), foreignA.toUpperCase(), 'nope', 7] } };
        expect(await pruneOwnRegistrations(true)).toBe('nothing');
        expect(drops()).toHaveLength(0);
    });

    it('does nothing when the phone holds no identity', async () => {
        useAuthStore.setState({ privasysId: null, credentials: [] });
        expect(await pruneOwnRegistrations(true)).toBe('skipped');
        expect(calls).toHaveLength(0);
    });
});

describe('when it runs', () => {
    beforeEach(() => {
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${MAIN}`), foreignA].sort() } };
    });

    it('once a day at start', async () => {
        expect(await pruneOwnRegistrations()).toBe('dropped');
        calls = [];
        expect(await pruneOwnRegistrations()).toBe('skipped');
        expect(calls).toHaveLength(0);
    });

    it('again at the next start when a run failed, however recent', async () => {
        await pruneOwnRegistrations();
        dropStatus = 500;
        expect(await pruneOwnRegistrations(true)).toBe('failed');
        dropStatus = 200;
        calls = [];
        expect(await pruneOwnRegistrations()).toBe('dropped');
        expect(drops()).toHaveLength(1);
    });
});

describe('a registration made at the same time', () => {
    const LATE = 'identity-signed-in-meanwhile-01';
    const lateHandle = sha256hex(`${TOKEN}\u0000${LATE}`);

    it('is not dropped when the identity was added while the listing was on its way', async () => {
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${MAIN}`), lateHandle, foreignA].sort() } };
        // The sign-in finishes between the run's start and the listing's answer.
        onList = () => {
            const s = useAuthStore.getState();
            useAuthStore.setState({ credentials: [...s.credentials, cred({ userHandle: bytesToBase64url(utf8(LATE)) })] });
        };
        expect(await pruneOwnRegistrations(true)).toBe('dropped');
        expect(drops()[0]!.body.handles).toEqual([foreignA]);
    });

    it('holds every run off while identities are being added, and owes nothing for it', async () => {
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${MAIN}`), foreignA].sort() } };
        await whileAddingIdentities(async () => {
            expect(await pruneOwnRegistrations(true)).toBe('skipped');
        });
        expect(calls).toHaveLength(0);
        expect(mockStore.size).toBe(0);
    });

    it('drops nothing when a restore starts while the listing is on its way', async () => {
        listAnswer = { status: 200, body: { handles: [sha256hex(`${TOKEN}\u0000${MAIN}`), foreignA].sort() } };
        // The restore begins after the run's first check, while the listing
        // is on its way.
        let finishRestore!: () => void;
        onList = () => {
            void whileAddingIdentities(() => new Promise<void>((r) => (finishRestore = r)));
        };
        expect(await pruneOwnRegistrations(true)).toBe('skipped');
        expect(drops()).toHaveLength(0);
        expect(mockStore.size).toBe(0);
        finishRestore();
    });
});
