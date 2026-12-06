// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pinned wallet keys in the device registry: each phone's approval and
 * receive keys travel in its own entry and are never dropped or replaced by
 * another phone's copy, and the holder record travels beside them, merged by
 * the record's own rules, so a phone takes it only when it extends or
 * out-ranks the copy it holds.
 */

jest.mock('expo-crypto', () => ({
    getRandomBytes: (n: number) => new Uint8Array(require('crypto').randomBytes(n)),
}));
const mockStore = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStore.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStore.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStore.delete(k)),
}));
jest.mock('expo-device', () => ({ modelName: 'Test Phone' }));
jest.mock('@/stores/notice', () => ({ notify: jest.fn() }));
jest.mock('@/i18n', () => ({ i18next: { t: (k: string) => k } }));
jest.mock('@/services/sovereign', () => ({
    ensureDataRoot: jest.fn(async () => new Uint8Array(32).fill(9)),
}));

import { p256 } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

import {
    emptyRegistry,
    ensureDevice,
    mergeRegistries,
    openRegistry,
    sealRegistry,
    setHolderKeys,
    syncRegistry,
    type Registry,
    type RegistryHolder,
} from '@/services/devices';
import {
    holderRootFromDataRoot,
    deviceId,
    type DeviceEntry,
    holderId as holderIdOf,
    resolveRecord,
    signAsDevice,
    signAsRoot,
    type SignedStatement,
    statementText,
    textHash,
} from '@/services/holder-record';
import { addStatements, localResolution } from '@/services/holder-store';
import { bytesToHex } from '@/utils/encoding';

const utf8 = (s: string) => new TextEncoder().encode(s);

const ROOT = holderRootFromDataRoot(sha256(utf8('holder registry')));
const HOLDER = holderIdOf(ROOT.publicKey);

/** A phone's approval and receive keys, made here. */
function phoneKeys(label: string) {
    const sk = sha256(utf8(`approval ${label}`));
    const approvalKey = bytesToHex(p256.getPublicKey(sk, false));
    const receiveKey = bytesToHex(p256.getPublicKey(sha256(utf8(`receive ${label}`)), false));
    const entry: DeviceEntry = { deviceId: deviceId(p256.getPublicKey(sk, false)), approvalKey, receiveKey, attestation: null };
    return { sk, keys: { approvalKey, receiveKey }, entry };
}
const A = phoneKeys('a');
const B = phoneKeys('b');
const C = phoneKeys('c');

const genesisText = statementText({
    kind: 'genesis',
    holderId: HOLDER,
    seq: 0,
    prev: null,
    rootEpoch: 0,
    signer: 'root',
    rootPub: bytesToHex(ROOT.publicKey),
    devices: [A.entry, B.entry].sort((x, y) => (x.deviceId < y.deviceId ? -1 : 1)),
    issuedAt: 100,
});
const GENESIS: SignedStatement = { text: genesisText, signature: signAsRoot(genesisText, ROOT.secretKey) };
const HEAD0 = textHash(genesisText);
const after = { holderId: HOLDER, seq: 1, prev: HEAD0, rootEpoch: 0, issuedAt: 200 };

/** A adds C: a phone's statement after the genesis. */
let ADD_C: SignedStatement;
/** The root removes B: a root statement after the genesis, which out-ranks any phone's. */
let ROOT_REMOVES_B: SignedStatement;

beforeAll(async () => {
    const addText = statementText({ ...after, kind: 'add_device', signer: A.entry.deviceId, device: C.entry });
    ADD_C = { text: addText, signature: await signAsDevice(addText, async (bytes) => p256.sign(bytes, A.sk, { format: 'der' })) };
    const removeText = statementText({ ...after, kind: 'remove_device', signer: 'root', deviceId: B.entry.deviceId });
    ROOT_REMOVES_B = { text: removeText, signature: signAsRoot(removeText, ROOT.secretKey) };
});

beforeEach(() => mockStore.clear());

const reg = (over: Partial<Registry>): Registry => ({ ...emptyRegistry(), ...over });
const phone = (id: string, keys?: { approvalKey: string; receiveKey: string }) => ({
    id,
    name: id,
    createdAt: 1,
    secret: 'AAAA',
    ...(keys ? { holderKeys: keys } : {}),
});
const record = (...statements: SignedStatement[]): RegistryHolder => ({ holderId: HOLDER, statements });
const head = (h: RegistryHolder | undefined) => (h ? resolveRecord(h.holderId, h.statements).state?.head : undefined);

describe("a phone's holder keys in the registry", () => {
    it('are kept through merges with copies that lack them, either way round', () => {
        const withKeys = reg({ devices: [phone('a', A.keys)] });
        const without = reg({ devices: [phone('a')] });
        expect(mergeRegistries(withKeys, without).devices[0].holderKeys).toEqual(A.keys);
        expect(mergeRegistries(without, withKeys).devices[0].holderKeys).toEqual(A.keys);
    });

    it("are not replaced by another phone's copy, and malformed ones are not taken", () => {
        const first = reg({ devices: [phone('a', A.keys)] });
        const other = reg({ devices: [phone('a', B.keys)] });
        expect(mergeRegistries(first, other).devices[0].holderKeys).toEqual(A.keys);
        const bad = reg({ devices: [phone('a', { approvalKey: 'zz', receiveKey: A.keys.receiveKey })] });
        expect(mergeRegistries(bad, reg({ devices: [phone('a')] })).devices[0]).not.toHaveProperty('holderKeys');
    });

    it('survive sealing and opening', () => {
        const key = new Uint8Array(32).fill(4);
        const r = reg({ devices: [phone('a', A.keys)], holder: record(GENESIS) });
        expect(openRegistry(key, sealRegistry(key, r))).toEqual(r);
    });

    it("are set by the phone's own entry, over any copy the registry had", async () => {
        const me = await ensureDevice();
        // The stored registry holds a wrong copy of this phone's keys.
        mockStore.set('privasys.registry', JSON.stringify(reg({ devices: [{ ...phone(me.id, B.keys), name: me.name }] })));
        await setHolderKeys(A.keys);
        const local = JSON.parse(mockStore.get('privasys.registry')!);
        expect(local.devices.find((d: any) => d.id === me.id).holderKeys).toEqual(A.keys);
    });
});

describe('the holder record in the registry', () => {
    it('is taken whole when one copy has none, and statements that extend it are added', () => {
        expect(mergeRegistries(reg({}), reg({ holder: record(GENESIS) })).holder).toEqual(record(GENESIS));
        const m = mergeRegistries(reg({ holder: record(GENESIS) }), reg({ holder: record(GENESIS, ADD_C) }));
        expect(m.holder?.statements).toHaveLength(2);
        expect(head(m.holder)).toBe(textHash(ADD_C.text));
    });

    it("moves to a root line that out-ranks a phone's, and never back", () => {
        const phoneLine = record(GENESIS, ADD_C);
        const rootLine = record(GENESIS, ROOT_REMOVES_B);
        expect(head(mergeRegistries(reg({ holder: phoneLine }), reg({ holder: rootLine })).holder)).toBe(textHash(ROOT_REMOVES_B.text));
        expect(head(mergeRegistries(reg({ holder: rootLine }), reg({ holder: phoneLine })).holder)).toBe(textHash(ROOT_REMOVES_B.text));
    });

    it('drops a statement that does not hold, and does not take another holder', () => {
        const forged = { ...ADD_C, signature: ROOT_REMOVES_B.signature };
        const m = mergeRegistries(reg({ holder: record(GENESIS) }), reg({ holder: record(GENESIS, forged) }));
        expect(m.holder?.statements).toEqual([GENESIS]);
        const other = { holderId: 'ab'.repeat(32), statements: [GENESIS] };
        expect(mergeRegistries(reg({ holder: record(GENESIS) }), reg({ holder: other })).holder).toEqual(record(GENESIS));
    });
});

describe('a sync', () => {
    const registryKey = hkdf(sha256, new Uint8Array(32).fill(9), undefined, utf8('privasys-identity-index/v1'), 32);
    let remote: Registry;
    let puts: Registry[];

    beforeEach(() => {
        puts = [];
        (global as any).fetch = jest.fn(async (_url: string, init?: { method?: string; body?: string }) => {
            if (init?.method === 'PUT') {
                const sent = openRegistry(registryKey, JSON.parse(init.body!).blob)!;
                puts.push(sent);
                remote = sent;
                return { ok: true, status: 200, json: async () => ({ version: puts.length + 1 }) };
            }
            return { ok: true, status: 200, json: async () => ({ blob: sealRegistry(registryKey, remote), version: 1 }) };
        });
    });

    it('brings the record to a phone without one, which notes its own device_id', async () => {
        await setHolderKeys(B.keys);
        remote = reg({ devices: [phone('a', A.keys)], holder: record(GENESIS) });
        await syncRegistry('session');
        const local = await localResolution();
        expect(local?.holderId).toBe(HOLDER);
        expect(local?.resolution.state?.head).toBe(HEAD0);
        expect((await ensureDevice()).holderDeviceId).toBe(B.entry.deviceId);
    });

    it("takes a record that out-ranks this phone's, and keeps this phone's when the registry's does not", async () => {
        await setHolderKeys(B.keys);
        await addStatements(HOLDER, [GENESIS, ADD_C]);
        remote = reg({ holder: record(GENESIS, ROOT_REMOVES_B) });
        await syncRegistry('session');
        expect((await localResolution())?.resolution.state?.head).toBe(textHash(ROOT_REMOVES_B.text));

        mockStore.clear();
        await setHolderKeys(B.keys);
        await addStatements(HOLDER, [GENESIS, ROOT_REMOVES_B]);
        remote = reg({ holder: record(GENESIS, ADD_C) });
        await syncRegistry('session');
        expect((await localResolution())?.resolution.state?.head).toBe(textHash(ROOT_REMOVES_B.text));
    });

    it("puts this phone's statements on the registry for the other phones", async () => {
        await setHolderKeys(A.keys);
        await addStatements(HOLDER, [GENESIS, ADD_C]);
        remote = reg({ holder: record(GENESIS) });
        await syncRegistry('session');
        expect(puts.at(-1)?.holder?.statements.map((s) => s.text)).toEqual([GENESIS.text, ADD_C.text]);
    });

    it('tells this phone when another device joins the record, never at its first record', async () => {
        const { notify } = jest.requireMock('@/stores/notice') as { notify: jest.Mock };
        notify.mockClear();
        await setHolderKeys(B.keys);
        remote = reg({ devices: [phone('a', A.keys)], holder: record(GENESIS) });
        await syncRegistry('session');
        expect(notify).not.toHaveBeenCalled();
        remote = reg({ devices: [phone('a', A.keys)], holder: record(GENESIS, ADD_C) });
        await syncRegistry('session');
        expect(notify).toHaveBeenCalledWith('devices.approverJoined', 'devices.approverJoinedBody');
    });

    it('changes nothing for a holder without pinning', async () => {
        remote = reg({ devices: [phone('a')] });
        await syncRegistry('session');
        expect(await localResolution()).toBeNull();
        expect(puts.every((p) => p.holder === undefined)).toBe(true);
    });
});
