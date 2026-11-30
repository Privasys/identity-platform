// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pinned wallet keys on the phone: turning pinning on, changing the phrase,
 * adding and removing phones, recovering with the phrase, and approving as the
 * holder. The phone's hardware keys are stood in for by P-256 keys held here,
 * so every statement is signed and verified for real.
 */

const mockStorage = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStorage.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStorage.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStorage.delete(k)),
}));
jest.mock('expo-crypto', () => ({
    getRandomBytes: (n: number) => new Uint8Array(n).fill(3),
    getRandomBytesAsync: async (n: number) => new Uint8Array(n).fill(3),
}));

/** The phone's hardware, by alias and kind: secret keys, and what the next call should do. */
const mockHardware = {
    keys: new Map<string, Uint8Array>(),
    cancel: false,
    fail: false,
    reasons: [] as string[],
};
jest.mock('../../modules/native-keys/src/index', () => {
    const { p256 } = require('@noble/curves/nist.js');
    const enc = require('@/utils/encoding');
    const make = (id: string, kind: string) => {
        if (mockHardware.fail) throw new Error('no biometric enrolled');
        const k = `${id}|${kind}`;
        if (!mockHardware.keys.has(k)) mockHardware.keys.set(k, p256.utils.randomSecretKey());
        return { keyId: id, publicKey: enc.bytesToBase64url(p256.getPublicKey(mockHardware.keys.get(k), false)), hardwareBacked: true };
    };
    return {
        generateApprovalKey: jest.fn(async (id: string) => make(id, 'approval')),
        generateReceiveKey: jest.fn(async (id: string) => make(id, 'receive')),
        signApproval: jest.fn(async (id: string, textB64: string, reason: string) => {
            mockHardware.reasons.push(reason);
            if (mockHardware.cancel) throw Object.assign(new Error('cancelled'), { code: 'ERR_APPROVAL_CANCELLED' });
            const sk = mockHardware.keys.get(`${id}|approval`);
            return { signature: enc.bytesToBase64url(p256.sign(enc.base64urlToBytes(textB64), sk, { format: 'der' })) };
        }),
        isApprovalCancelled: (e: any) => e?.code === 'ERR_APPROVAL_CANCELLED',
    };
});

const mockPhone = { id: 'phone-a' };
/** The holder's other phones as the registry lists them, and what each sync was given. */
const mockRegistry = { others: [] as any[], syncs: [] as (string | undefined)[], arrives: null as { holderId: string; statements: any[] } | null };
jest.mock('@/services/devices', () => ({
    cleanHolderKeys: (k: any) =>
        typeof k?.approvalKey === 'string' && /^04[0-9a-f]{128}$/.test(k.approvalKey) && /^04[0-9a-f]{128}$/.test(k.receiveKey) ? k : undefined,
    ensureDevice: jest.fn(async () => ({ id: mockPhone.id, secret: 's', name: 'Phone', createdAt: 1 })),
    setHolderDeviceId: jest.fn(async () => undefined),
    setHolderKeys: jest.fn(async () => undefined),
    registrySession: () => 'open-session',
    syncRegistry: jest.fn(async (session?: string) => {
        mockRegistry.syncs.push(session);
        const { addStatements, loadHolderRecord } = require('@/services/holder-store');
        // A record another phone started reaches this one, as adoptRegistryHolder takes it.
        if (mockRegistry.arrives && !(await loadHolderRecord())) {
            await addStatements(mockRegistry.arrives.holderId, mockRegistry.arrives.statements);
        }
        const holder = await loadHolderRecord();
        return {
            identities: [],
            devices: [{ id: mockPhone.id, name: 'Phone', createdAt: 1, secret: 's' }, ...mockRegistry.others],
            revoked: [],
            epochs: [],
            ...(holder ? { holder } : {}),
        };
    }),
}));

/** The phrase the next ceremony makes, and what it was asked to do. */
const mockCeremony = { phrase: '', registered: [] as string[] };
jest.mock('@/services/sovereign', () => ({
    establishPhraseWithBackup: jest.fn(async (_s: string, _m: string | null, _seed: string | null, step?: (p: string) => Promise<() => Promise<void>>) => {
        const finish = step ? await step(mockCeremony.phrase) : null;
        mockCeremony.registered.push(mockCeremony.phrase);
        if (finish) await finish();
        return { phrase: mockCeremony.phrase };
    }),
}));

import { createHash } from 'crypto';

import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { entropyToMnemonic } from '@/services/bip39';
import { setHolderDeviceId, setHolderKeys } from '@/services/devices';
import {
    adoptHolderRecord,
    approveAsHolder,
    ensureHolderDevice,
    HolderError,
    holderPhraseStep,
    isHolderApproval,
    pairingHolderKeys,
    pinnedHolder,
    prepareAddDevice,
    publishHolderKeys,
    recoverHolder,
    removeFromRecord,
    removeWithPhrase,
    turnOnPinning,
} from '@/services/holder';
import {
    deriveHolderRoot,
    deviceId,
    holderApprovalText,
    holderId as holderIdOf,
    parseStatement,
    resolveRecord,
    signAsRoot,
    statementText,
    textHash,
    verifyDeviceSignature,
} from '@/services/holder-record';
import { loadHolderRecord } from '@/services/holder-store';
import type { VaultApprovalRequest } from '@/services/vault-approval-api';
import { bindingVaultOp } from '@/services/vault-binding';
import type { VaultIdentity } from '@/services/vault-identity';
import { base64urlToBytes, bytesToBase64url, bytesToHex } from '@/utils/encoding';

const utf8 = (s: string) => new TextEncoder().encode(s);
const phraseOf = (label: string) => entropyToMnemonic(sha256(utf8(`holder flows ${label}`))).join(' ');
const PHRASE_1 = phraseOf('1');
const PHRASE_2 = phraseOf('2');

/** A phone's keys made elsewhere, as its pairing code carries them, and as it publishes them in the registry. */
function otherPhone(label: string) {
    const approval = p256.getPublicKey(sha256(utf8(`approval ${label}`)), false);
    const receive = p256.getPublicKey(sha256(utf8(`receive ${label}`)), false);
    return {
        keys: { approvalKey: bytesToBase64url(approval), receiveKey: bytesToBase64url(receive) },
        published: { approvalKey: bytesToHex(approval), receiveKey: bytesToHex(receive) },
        deviceId: deviceId(approval),
    };
}

/** Another phone of the holder in the registry, with the keys it published or none. */
function listed(label: string, published = true) {
    const o = otherPhone(label);
    mockRegistry.others.push({ id: `phone-${label}`, name: `Phone ${label.toUpperCase()}`, createdAt: 2, secret: 's', ...(published ? { holderKeys: o.published } : {}) });
    return o;
}

/** Clear this phone, and make the next one. */
function newPhone(id: string) {
    mockStorage.clear();
    mockPhone.id = id;
}

beforeEach(() => {
    newPhone('phone-a');
    mockHardware.keys.clear();
    mockHardware.cancel = false;
    mockHardware.fail = false;
    mockHardware.reasons = [];
    mockCeremony.phrase = PHRASE_1;
    mockCeremony.registered = [];
    mockRegistry.others = [];
    mockRegistry.syncs = [];
    mockRegistry.arrives = null;
    (setHolderDeviceId as jest.Mock).mockClear();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});

afterEach(() => jest.restoreAllMocks());

async function pinOn() {
    const r = await turnOnPinning('session', 'seed');
    const held = await pinnedHolder();
    if (!held) throw new Error('not pinned');
    return { r, held };
}

describe('this phone', () => {
    it('makes its approval and receive keys once, under aliases that follow its id', async () => {
        const d = await ensureHolderDevice();
        expect(d.aliases).toEqual({ approval: 'privasys-approval-phone-a', receive: 'privasys-receive-phone-a' });
        expect(d.deviceId).toBe(deviceId(Buffer.from(d.approvalKey, 'hex')));
        expect(d.receiveKey).not.toBe(d.approvalKey);
        expect(await ensureHolderDevice()).toEqual(d);
    });

    it('publishes its keys in the registry at start-up, quietly, or none when it cannot make them', async () => {
        (setHolderKeys as jest.Mock).mockClear();
        await publishHolderKeys();
        const d = await ensureHolderDevice();
        expect(setHolderKeys).toHaveBeenLastCalledWith({ approvalKey: d.approvalKey, receiveKey: d.receiveKey });
        expect(mockHardware.reasons).toEqual([]);
        newPhone('phone-b');
        mockHardware.fail = true;
        (setHolderKeys as jest.Mock).mockClear();
        await expect(publishHolderKeys()).resolves.toBeUndefined();
        expect(setHolderKeys).not.toHaveBeenCalled();
    });

    it('offers its keys for the pairing code, or none when it cannot make them', async () => {
        const keys = await pairingHolderKeys();
        expect(keys?.approvalKey).toMatch(/^[A-Za-z0-9_-]{87}$/);
        newPhone('phone-b');
        mockHardware.fail = true;
        expect(await pairingHolderKeys()).toBeNull();
    });
});

describe('turning pinning on', () => {
    it('starts a record whose root is the new phrase and whose one phone is this one', async () => {
        const { r, held } = await pinOn();
        expect(r.phrase).toBe(PHRASE_1);
        const root = deriveHolderRoot(PHRASE_1);
        expect(held.holderId).toBe(holderIdOf(root.publicKey));
        expect(held.state.rootPub).toBe(bytesToHex(root.publicKey));
        expect(held.enrolled).toBe(true);
        expect([...held.state.devices.keys()]).toEqual([held.device?.deviceId]);
        expect(setHolderDeviceId).toHaveBeenCalledWith(held.device?.deviceId);
        // The root signs; the phone is never asked.
        expect(mockHardware.reasons).toEqual([]);
        // Nothing of the phrase or the root is kept.
        const kept = [...mockStorage.values()].join('\n');
        expect(kept).not.toContain(PHRASE_1.split(' ')[0] + ' ' + PHRASE_1.split(' ')[1]);
    });

    it('refuses a holder who already has a record', async () => {
        await pinOn();
        await expect(turnOnPinning('session', 'seed')).rejects.toMatchObject({ reason: 'has-record' });
    });

    it('refuses, naming them, while any phone has not published its keys, and signs nothing', async () => {
        listed('b');
        listed('c', false);
        mockRegistry.others.push({ id: 'phone-d', name: 'Phone D', createdAt: 3, secret: 's', holderKeys: { approvalKey: '04' + '00'.repeat(64), receiveKey: '04' + '11'.repeat(64) } });
        const err = await turnOnPinning('session', 'seed').catch((e) => e);
        expect(err).toBeInstanceOf(HolderError);
        expect(err).toMatchObject({ reason: 'phones-not-ready', phones: ['Phone C', 'Phone D'] });
        expect(mockCeremony.registered).toEqual([]);
        expect(await loadHolderRecord()).toBeNull();
        expect(mockRegistry.syncs).toEqual(['session']);
    });

    it('enrols every phone the registry lists, by the keys each published, and sends the genesis to them', async () => {
        const b = listed('b');
        const c = listed('c');
        const { held } = await pinOn();
        const ids = [held.device!.deviceId, b.deviceId, c.deviceId].sort();
        expect([...held.state.devices.keys()].sort()).toEqual(ids);
        const genesis = parseStatement((await loadHolderRecord())!.statements[0].text);
        expect(genesis.kind === 'genesis' && genesis.devices.map((d) => d.deviceId)).toEqual(ids);
        expect(held.state.devices.get(b.deviceId)).toMatchObject({ approvalKey: b.published.approvalKey, receiveKey: b.published.receiveKey });
        // Read before the ceremony, then the genesis goes out with the session given.
        expect(mockRegistry.syncs).toEqual(['session', 'session']);
        expect(mockHardware.reasons).toEqual([]);
    });
});

/**
 * Another phone turned pinning on with PHRASE_1, enrolling this one, and its
 * record reaches this phone at its next sync.
 */
async function recordFromAnotherPhone() {
    const me = await ensureHolderDevice();
    const root = deriveHolderRoot(PHRASE_1);
    const holderId = holderIdOf(root.publicKey);
    const text = statementText({
        kind: 'genesis',
        holderId,
        seq: 0,
        prev: null,
        rootEpoch: 0,
        signer: 'root',
        rootPub: bytesToHex(root.publicKey),
        devices: [{ deviceId: me.deviceId, approvalKey: me.approvalKey, receiveKey: me.receiveKey, attestation: null }],
        issuedAt: Math.floor(Date.now() / 1000),
    });
    mockRegistry.arrives = { holderId, statements: [{ text, signature: signAsRoot(text, root.secretKey) }] };
    return holderId;
}

describe('a second phone, after another turned pinning on', () => {
    it('mints no second phrase when turning pinning on: it takes the record instead', async () => {
        const holderId = await recordFromAnotherPhone();
        mockCeremony.phrase = PHRASE_2;
        await expect(turnOnPinning('session', 'seed')).rejects.toMatchObject({ reason: 'has-record' });
        expect(mockCeremony.registered).toEqual([]);
        const held = await pinnedHolder();
        expect(held?.holderId).toBe(holderId);
        expect(held?.enrolled).toBe(true);
    });

    it('moves that record to a new phrase instead of starting another', async () => {
        const holderId = await recordFromAnotherPhone();
        const step = await holderPhraseStep('Regenerate Phrase', 'session');
        const finish = await step!(PHRASE_2);
        expect(mockHardware.reasons).toEqual(['Regenerate Phrase']);
        await finish();
        const held = await pinnedHolder();
        expect(held?.holderId).toBe(holderId);
        expect(held?.state.rootEpoch).toBe(1);
        expect(held?.state.rootPub).toBe(bytesToHex(deriveHolderRoot(PHRASE_2).publicKey));
    });
});

describe('changing the phrase', () => {
    it('changes nothing for a holder without a record when no session is given', async () => {
        expect(await holderPhraseStep('Regenerate')).toBeUndefined();
    });

    it('starts the record with the new phrase for a holder without one, pinning being the default', async () => {
        const b = listed('b');
        const step = await holderPhraseStep('Regenerate', 'session');
        expect(step).toBeDefined();
        const commit = await step!(PHRASE_1);
        await commit();
        const held = await pinnedHolder();
        expect(held?.holderId).toBe(holderIdOf(deriveHolderRoot(PHRASE_1).publicKey));
        expect([...held!.state.devices.keys()].sort()).toEqual([held!.device!.deviceId, b.deviceId].sort());
        // The root signs the genesis; no Face ID is asked.
        expect(mockHardware.reasons).toEqual([]);
    });

    it('leaves the phrase plain while a phone has not published its keys, for Home to offer later', async () => {
        listed('c', false);
        expect(await holderPhraseStep('Regenerate', 'session')).toBeUndefined();
        expect(await loadHolderRecord()).toBeNull();
    });

    it('moves the root to the new phrase, signed by this phone with Face ID', async () => {
        await pinOn();
        const step = await holderPhraseStep('Regenerate Phrase');
        const finish = await step!(PHRASE_2);
        expect(mockHardware.reasons).toEqual(['Regenerate Phrase']);
        // Prepared before the phrase is registered, kept only once finished.
        expect((await pinnedHolder())?.state.rootEpoch).toBe(0);
        await finish();
        const after = await pinnedHolder();
        expect(after?.state.rootEpoch).toBe(1);
        expect(after?.state.rootPub).toBe(bytesToHex(deriveHolderRoot(PHRASE_2).publicKey));
    });

    it('signs nothing when the holder dismisses Face ID', async () => {
        await pinOn();
        mockHardware.cancel = true;
        const step = await holderPhraseStep('Regenerate Phrase');
        await expect(step!(PHRASE_2)).rejects.toMatchObject({ code: 'ERR_APPROVAL_CANCELLED' });
        expect((await loadHolderRecord())?.statements).toHaveLength(1);
    });
});

describe('adding a phone', () => {
    it('sends nothing of a record the holder does not have', async () => {
        expect(await prepareAddDevice(otherPhone('b').keys, 'Add a device')).toBeNull();
    });

    it('signs an add_device for the new phone, kept only once the send went through', async () => {
        await pinOn();
        const b = otherPhone('b');
        const add = await prepareAddDevice(b.keys, 'Add a device');
        expect(mockHardware.reasons).toEqual(['Add a device']);
        expect(add?.transfer.statements).toHaveLength(2);
        expect(parseStatement(add!.transfer.statements[1].text)).toMatchObject({ kind: 'add_device', device: { deviceId: b.deviceId } });
        expect((await loadHolderRecord())?.statements).toHaveLength(1);
        await add!.commit();
        expect((await pinnedHolder())?.state.devices.has(b.deviceId)).toBe(true);
        // The same phone again is refused before anyone is asked.
        mockHardware.reasons = [];
        await expect(prepareAddDevice(b.keys, 'Add a device')).rejects.toThrow(/already/);
        expect(mockHardware.reasons).toEqual([]);
    });

    it('refuses a new phone without keys, and a phone that is not enrolled cannot add one', async () => {
        await pinOn();
        await expect(prepareAddDevice(undefined, 'Add a device')).rejects.toMatchObject({ reason: 'new-phone-no-keys' });
        expect(mockHardware.reasons).toEqual([]);
        await removeFromRecord((await pinnedHolder())!.device!.deviceId, 'Remove this device');
        mockHardware.reasons = [];
        await expect(prepareAddDevice(otherPhone('b').keys, 'Add a device')).rejects.toMatchObject({ reason: 'not-enrolled' });
        expect(mockHardware.reasons).toEqual([]);
    });

    it('lets the new phone keep the record that enrols it', async () => {
        // The new phone makes its keys first, for its pairing code.
        newPhone('phone-b');
        const keys = await pairingHolderKeys();
        const bStorage = new Map(mockStorage);
        // The old phone, pinned, adds it.
        newPhone('phone-a');
        await pinOn();
        const add = await prepareAddDevice(keys, 'Add a device');
        // Back on the new phone.
        mockStorage.clear();
        bStorage.forEach((v, k) => mockStorage.set(k, v));
        mockPhone.id = 'phone-b';
        await adoptHolderRecord(add!.transfer);
        const held = await pinnedHolder();
        expect(held?.enrolled).toBe(true);
        expect(setHolderDeviceId).toHaveBeenLastCalledWith(held?.device?.deviceId);
    });

    it('refuses a record that does not hold', async () => {
        await pinOn();
        const record = await loadHolderRecord();
        newPhone('phone-b');
        const forged = { ...record!.statements[0], signature: record!.statements[0].signature.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) };
        await expect(adoptHolderRecord({ holderId: record!.holderId, statements: [forged] })).rejects.toThrow();
        expect(await loadHolderRecord()).toBeNull();
    });
});

describe('removing a phone', () => {
    it('signs a remove_device for another phone, or this one', async () => {
        await pinOn();
        const b = otherPhone('b');
        await (await prepareAddDevice(b.keys, 'Add a device'))!.commit();
        expect(await removeFromRecord(b.deviceId, 'Remove device')).toBe(true);
        expect((await pinnedHolder())?.state.removed.has(b.deviceId)).toBe(true);
        const me = (await pinnedHolder())!.device!.deviceId;
        expect(await removeFromRecord(me, 'Remove this device')).toBe(true);
        expect((await pinnedHolder())?.enrolled).toBe(false);
        expect(mockHardware.reasons).toEqual(['Add a device', 'Remove device', 'Remove this device']);
    });

    it('does nothing without a record, or for a phone the record does not hold', async () => {
        expect(await removeFromRecord('ab'.repeat(32), 'Remove device')).toBe(false);
        await pinOn();
        expect(await removeFromRecord(undefined, 'Remove device')).toBe(false);
        expect(await removeFromRecord('ab'.repeat(32), 'Remove device')).toBe(false);
        expect(mockHardware.reasons).toEqual([]);
    });

    it('asks for the phrase when this phone cannot sign the removal, and the phrase root signs it', async () => {
        const b = listed('b');
        const { held } = await pinOn();
        // This phone leaves the record, so it can no longer sign for it.
        await removeFromRecord(held.device!.deviceId, 'Remove this device');
        const before = (await loadHolderRecord())!.statements.length;
        mockHardware.reasons = [];
        await expect(removeFromRecord(b.deviceId, 'Remove device')).rejects.toMatchObject({ reason: 'needs-phrase' });
        expect((await loadHolderRecord())!.statements).toHaveLength(before);

        // A phrase that is not the record's root, or not a phrase at all, signs nothing.
        await expect(removeFromRecord(b.deviceId, 'Remove device', PHRASE_2)).rejects.toMatchObject({ reason: 'wrong-phrase' });
        await expect(removeWithPhrase(b.deviceId, 'not a phrase')).rejects.toMatchObject({ reason: 'wrong-phrase' });
        expect((await loadHolderRecord())!.statements).toHaveLength(before);

        // The current phrase, typed loosely, does; no Face ID is asked.
        const syncs = mockRegistry.syncs.length;
        expect(await removeFromRecord(b.deviceId, 'Remove device', `  ${PHRASE_1.toUpperCase()}  `)).toBe(true);
        const after = await pinnedHolder();
        expect(after?.state.removed.has(b.deviceId)).toBe(true);
        const last = (await loadHolderRecord())!.statements.at(-1)!;
        expect(parseStatement(last.text)).toMatchObject({ kind: 'remove_device', signer: 'root', deviceId: b.deviceId });
        expect(mockHardware.reasons).toEqual([]);
        // The removal goes to the other phones.
        expect(mockRegistry.syncs.length).toBe(syncs + 1);
        // Nothing of the phrase is kept.
        expect([...mockStorage.values()].join('\n')).not.toContain(PHRASE_1.split(' ').slice(0, 2).join(' '));
    });
});

describe('recovering with the phrase', () => {
    async function pinnedWithTwoPhones() {
        const { held } = await pinOn();
        await (await prepareAddDevice(otherPhone('b').keys, 'Add a device'))!.commit();
        return held;
    }

    it('finds nothing for a holder without a record', async () => {
        expect(await recoverHolder(PHRASE_1)).toBe('none');
    });

    it('removes every enrolled phone and adds this one, with the root, and keeps no root', async () => {
        const held = await pinnedWithTwoPhones();
        // The record as the new phone finds it (the transport answers this phone's copy).
        const record = await loadHolderRecord();
        mockStorage.clear();
        await Promise.resolve();
        for (const [i, s] of record!.statements.entries()) mockStorage.set(`privasys.holder.statement.${i}`, JSON.stringify(s));
        mockStorage.set('privasys.holder.count', String(record!.statements.length));
        mockStorage.set('privasys.holder.id', record!.holderId);
        mockPhone.id = 'phone-new';
        mockHardware.reasons = [];

        expect(await recoverHolder(PHRASE_1, held.holderId)).toBe('recovered');
        const after = await pinnedHolder();
        expect(after?.enrolled).toBe(true);
        expect([...after!.state.devices.keys()]).toEqual([after!.device!.deviceId]);
        expect(after!.state.removed.size).toBe(2);
        // The root signed: no Face ID was asked.
        expect(mockHardware.reasons).toEqual([]);
        const kinds = (await loadHolderRecord())!.statements.slice(2).map((s) => [parseStatement(s.text).kind, parseStatement(s.text).signer]);
        expect(kinds).toEqual([['remove_device', 'root'], ['remove_device', 'root'], ['add_device', 'root']]);
    });

    it('signs nothing with a phrase that is not the current root', async () => {
        await pinnedWithTwoPhones();
        const step = await holderPhraseStep('Regenerate Phrase');
        await (await step!(PHRASE_2))();
        const before = (await loadHolderRecord())!.statements.length;
        expect(await recoverHolder(PHRASE_1)).toBe('wrong-phrase');
        expect((await loadHolderRecord())!.statements).toHaveLength(before);
        // The current phrase still works, found through the hint.
        const id = (await loadHolderRecord())!.holderId;
        expect(await recoverHolder(PHRASE_2, id)).toBe('recovered');
    });
});

// ---------------------------------------------------------------- approving

const NOW = 1_800_000_000;
const PUBLISHED = '6b516eab16067c519627e6fe26b636da861ccf5722f20ea37ef6559b8925b435';
function vaultIdentity(pubByte: number): VaultIdentity {
    const billing = 'b'.repeat(64);
    const pub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, pubByte)]);
    const id = createHash('sha256').update('privasys-vault-member-v1\n').update(pub).digest('hex');
    const quote = Buffer.alloc(48 + 384 + 16);
    quote.writeUInt16LE(3, 0);
    Buffer.from(PUBLISHED, 'hex').copy(quote, 48 + 64);
    createHash('sha256').update(`privasys-vault-identity-v1\n${id}\n${billing}`).digest().copy(quote, 48 + 320);
    return { member_id: id, member_public_key: pub.toString('hex'), billing_id: billing, mrenclave: PUBLISHED, quote_b64: quote.toString('base64url') };
}

/** A holder approval as privasys.id relays it. */
function holderRequest(holderId: string, holderHead: string): VaultApprovalRequest {
    const v = vaultIdentity(1);
    const binding = {
        members: [v.member_id],
        op: 'export',
        handle: 'vaults/x/k',
        target: '-',
        policy_version: 2,
        approver: holderId,
        holder_head: holderHead,
        nonce: 'AAAAAAAAAAAAAAAAAAAAAA',
        exp: NOW + 120,
    };
    const vaultOp = bindingVaultOp({
        members: binding.members,
        op: 'export',
        handle: binding.handle,
        policyVersion: binding.policy_version,
        approver: holderId,
        holderHead,
        nonce: binding.nonce,
        exp: binding.exp,
    });
    return {
        vault_op: vaultOp,
        options: { publicKey: { challenge: vaultOp } },
        summary: { operation: 'export', handle: binding.handle, measurement: '', policy_version: 2, binding, member_identities: [v] },
        expires_at: NOW + 120,
    } as VaultApprovalRequest;
}

describe('approving as the holder', () => {
    let posted: { url: string; body: any }[];
    beforeEach(() => {
        posted = [];
        (global as any).fetch = jest.fn(async (url: string, init: { body: string }) => {
            posted.push({ url, body: JSON.parse(init.body) });
            return { ok: true, status: 200, text: async () => '' };
        });
    });

    it('tells a holder approval from an issuer one', async () => {
        const req = holderRequest('ab'.repeat(32), 'cd'.repeat(32));
        expect(isHolderApproval(req)).toBe(true);
        expect(isHolderApproval({ summary: { ...req.summary, binding: { ...req.summary.binding!, approver: 'oidc:0:u' } } })).toBe(false);
    });

    it('signs the binding text with the approval key and posts the record after the head', async () => {
        const { held } = await pinOn();
        const genesisHead = held.state.head;
        // The phrase changed since the caller read the head: the proof carries that statement.
        await (await (await holderPhraseStep('Regenerate Phrase'))!(PHRASE_2))();
        mockHardware.reasons = [];

        const req = holderRequest(held.holderId, genesisHead);
        await approveAsHolder(req, 'Approve key export', NOW);
        expect(mockHardware.reasons).toEqual(['Approve key export']);
        expect(posted).toHaveLength(1);
        expect(posted[0].url).toContain(`/fido2/vault-approval/holder-complete?challenge=${encodeURIComponent(req.vault_op)}`);
        const body = posted[0].body;
        expect(body.device_id).toBe(held.device!.deviceId);
        expect(body.statements).toHaveLength(1);
        expect(parseStatement(body.statements[0].text).kind).toBe('move_root');
        const text = holderApprovalText({
            members: req.summary.binding!.members,
            op: 'export',
            handle: 'vaults/x/k',
            policyVersion: 2,
            nonce: 'AAAAAAAAAAAAAAAAAAAAAA',
            exp: NOW + 120,
            holderId: held.holderId,
            holderHead: genesisHead,
        });
        expect(verifyDeviceSignature(text, body.signature, held.device!.approvalKey)).toBe(true);
    });

    it('refuses another holder, a head off its line, a removed phone and an expired request', async () => {
        const { held } = await pinOn();
        await expect(approveAsHolder(holderRequest('ab'.repeat(32), held.state.head), 'Approve', NOW)).rejects.toThrow(/holder this phone is not/);
        await expect(approveAsHolder(holderRequest(held.holderId, 'cd'.repeat(32)), 'Approve', NOW)).rejects.toThrow(/send the holder record/);
        await expect(approveAsHolder(holderRequest(held.holderId, held.state.head), 'Approve', NOW + 600)).rejects.toMatchObject({
            reason: 'not-holder-approval',
        });
        await removeFromRecord(held.device!.deviceId, 'Remove this device');
        mockHardware.reasons = [];
        await expect(approveAsHolder(holderRequest(held.holderId, held.state.head), 'Approve', NOW)).rejects.toThrow(/not enrolled/);
        expect(mockHardware.reasons).toEqual([]);
        expect(posted).toEqual([]);
    });

    it('refuses a request whose fields do not make its capability', async () => {
        const { held } = await pinOn();
        const req = holderRequest(held.holderId, held.state.head);
        await expect(approveAsHolder({ ...req, vault_op: 'A'.repeat(43) }, 'Approve', NOW)).rejects.toMatchObject({ reason: 'not-holder-approval' });
        expect(mockHardware.reasons).toEqual([]);
    });
});

it('the text vectors agree: a root statement built here verifies there', () => {
    // A sanity check of the test's own fixtures against the library.
    const root = deriveHolderRoot(PHRASE_1);
    const a = otherPhone('a');
    const text = statementText({
        kind: 'genesis',
        holderId: holderIdOf(root.publicKey),
        seq: 0,
        prev: null,
        rootEpoch: 0,
        signer: 'root',
        rootPub: bytesToHex(root.publicKey),
        devices: [{ deviceId: a.deviceId, approvalKey: bytesToHex(base64urlToBytes(a.keys.approvalKey)), receiveKey: bytesToHex(base64urlToBytes(a.keys.receiveKey)), attestation: null }],
        issuedAt: 1,
    });
    const r = resolveRecord(holderIdOf(root.publicKey), [{ text, signature: signAsRoot(text, root.secretKey) }]);
    expect(r.state?.head).toBe(textHash(text));
});
