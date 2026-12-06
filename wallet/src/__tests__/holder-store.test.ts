// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * This phone's copy of its holder record: one entry per statement, the count
 * written last, nothing kept that does not hold, the approval checks the card
 * relies on, and a clear that leaves nothing. The transport stub answers this
 * copy and sends nothing.
 */

const mockStorage = new Map<string, string>();
// The identity for the platform: the account the CLI reads the record as.
jest.mock('@/services/platform-token', () => ({
    callWithPlatformToken: jest.fn(async (call: (t: string) => Promise<Response>) => ({ res: await call('platform-token'), token: 'platform-token' })),
}));
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStorage.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(k)),
}));
// The record's index brings the phrase derivation, and with it the word list's randomness.
jest.mock('expo-crypto', () => ({ getRandomBytesAsync: async (n: number) => new Uint8Array(n) }));

import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';

import {
    deviceId,
    type DeviceEntry,
    holderId as holderIdOf,
    type HolderStatement,
    signAsRoot,
    type SignedStatement,
    statementText,
    textHash,
} from '@/services/holder-record';
import {
    addStatements,
    clearHolderLocalState,
    holderApprovalFor,
    holderApprovalStands,
    holderIdOnPhone,
    loadHolderAliases,
    loadHolderDevice,
    loadHolderRecord,
    saveHolderAliases,
    saveHolderDevice,
} from '@/services/holder-store';
import { fetchRecord, publishStatements } from '@/services/holder-transport';
import { bytesToHex } from '@/utils/encoding';

const utf8 = (s: string) => new TextEncoder().encode(s);
const secret = (s: string) => sha256(utf8(`holder store ${s}`));

function phone(label: string): DeviceEntry {
    const approval = p256.getPublicKey(secret(`approval ${label}`), false);
    return {
        deviceId: deviceId(approval),
        approvalKey: bytesToHex(approval),
        receiveKey: bytesToHex(p256.getPublicKey(secret(`receive ${label}`), false)),
        attestation: null,
    };
}

function holder(label: string) {
    const sk = secret(`root ${label}`);
    const pub = ed25519.getPublicKey(sk);
    return { sk, pub, id: holderIdOf(pub) };
}

const A = phone('a');
const B = phone('b');

function genesis(h: ReturnType<typeof holder>, devices: DeviceEntry[]): SignedStatement {
    const text = statementText({
        kind: 'genesis',
        holderId: h.id,
        seq: 0,
        prev: null,
        rootEpoch: 0,
        signer: 'root',
        rootPub: bytesToHex(h.pub),
        devices,
        issuedAt: 1,
    });
    return { text, signature: signAsRoot(text, h.sk) };
}

function byRoot(h: ReturnType<typeof holder>, prev: SignedStatement, seq: number, body: Partial<HolderStatement>): SignedStatement {
    const text = statementText({ holderId: h.id, seq, prev: textHash(prev.text), rootEpoch: 0, signer: 'root', issuedAt: 2, ...body } as HolderStatement);
    return { text, signature: signAsRoot(text, h.sk) };
}

beforeEach(() => mockStorage.clear());

it('keeps nothing for a holder without a record', async () => {
    expect(await loadHolderRecord()).toBeNull();
    expect(await holderIdOnPhone()).toBeNull();
    expect(await loadHolderDevice()).toBeNull();
    expect(await holderApprovalStands('ab'.repeat(32), 'cd'.repeat(32))).toBe(false);
});

it('keeps each statement in its own entry, in receive order', async () => {
    const h = holder('1');
    const g = genesis(h, [A]);
    const add = byRoot(h, g, 1, { kind: 'add_device', device: B });
    await addStatements(h.id, [g]);
    const { state } = await addStatements(h.id, [add]);
    expect(state.devices.has(B.deviceId)).toBe(true);
    expect(mockStorage.get('privasys.holder.count')).toBe('2');
    // With when this phone received it, which the record's rules weigh.
    expect(JSON.parse(mockStorage.get('privasys.holder.statement.1')!)).toEqual({ ...add, receivedAt: expect.any(Number) });
    expect(await loadHolderRecord()).toEqual({ holderId: h.id, statements: [g, add].map((x) => ({ ...x, receivedAt: expect.any(Number) })) });
    expect(await holderIdOnPhone()).toBe(h.id);
});

it('refuses a statement that does not hold, and keeps the record as it was', async () => {
    const h = holder('1');
    const g = genesis(h, [A]);
    await addStatements(h.id, [g]);
    const bad = { ...byRoot(h, g, 1, { kind: 'add_device', device: B }), signature: genesis(holder('2'), [A]).signature };
    await expect(addStatements(h.id, [bad])).rejects.toMatchObject({ code: 'bad-signature' });
    expect((await loadHolderRecord())?.statements).toEqual([{ ...g, receivedAt: expect.any(Number) }]);
});

it('replaces the record of another holder only when asked', async () => {
    const one = holder('1');
    const two = holder('2');
    await addStatements(one.id, [genesis(one, [A])]);
    await expect(addStatements(two.id, [genesis(two, [B])])).rejects.toMatchObject({ code: 'wrong-holder' });
    await addStatements(two.id, [genesis(two, [B])], true);
    expect(await holderIdOnPhone()).toBe(two.id);
    expect(mockStorage.get('privasys.holder.count')).toBe('1');
});

it('lets this phone approve at a head on its line while it is enrolled, with the statements after the head', async () => {
    const h = holder('1');
    const g = genesis(h, [A, B].sort((x, y) => (x.deviceId < y.deviceId ? -1 : 1)));
    const removeB = byRoot(h, g, 1, { kind: 'remove_device', deviceId: B.deviceId });
    await addStatements(h.id, [g, removeB]);
    await saveHolderDevice({ ...A, aliases: { approval: 'a', receive: 'r' } });

    const at = await holderApprovalFor(h.id, textHash(g.text));
    expect(at.device.deviceId).toBe(A.deviceId);
    expect(at.tail).toEqual([removeB]);
    expect((await holderApprovalFor(h.id, textHash(removeB.text))).tail).toEqual([]);
    expect(await holderApprovalStands(holder('2').id, textHash(g.text))).toBe(false);
    expect(await holderApprovalStands(h.id, 'ef'.repeat(32))).toBe(false);

    // The removed phone may not approve.
    await saveHolderDevice({ ...B, aliases: { approval: 'a', receive: 'r' } });
    await expect(holderApprovalFor(h.id, textHash(g.text))).rejects.toMatchObject({ code: 'not-enrolled' });
});

it('clears everything, aliases included', async () => {
    const h = holder('1');
    await addStatements(h.id, [genesis(h, [A])]);
    await saveHolderAliases({ approval: 'privasys-approval-x', receive: 'privasys-receive-x' });
    await saveHolderDevice({ ...A, aliases: { approval: 'privasys-approval-x', receive: 'privasys-receive-x' } });
    expect(await loadHolderAliases()).toEqual({ approval: 'privasys-approval-x', receive: 'privasys-receive-x' });
    await clearHolderLocalState();
    expect([...mockStorage.keys()]).toEqual([]);
});

describe('the transport, until where records live is decided', () => {
    it('publishes nothing and says so', async () => {
        const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
        const fetchSpy = jest.fn();
        (global as any).fetch = fetchSpy;
        expect(await publishStatements('ab'.repeat(32), [])).toEqual({ published: false });
        expect(fetchSpy).not.toHaveBeenCalled();
        expect(log).toHaveBeenCalled();
        log.mockRestore();
    });

    it("fetches this phone's own copy, and nothing for another holder", async () => {
        const h = holder('1');
        const g = genesis(h, [A]);
        await addStatements(h.id, [g]);
        expect(await fetchRecord(h.id)).toEqual([g]);
        expect(await fetchRecord(holder('2').id)).toBeNull();
    });
});
