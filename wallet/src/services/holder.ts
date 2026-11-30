// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pinned wallet keys: what the holder's phones sign in the holder record, and
 * a holder's approval of a vault operation.
 *
 * Every phone of a pinned holder is in the holder record. Each phone makes its
 * approval and receive keys at start-up and publishes their public halves in
 * the device registry. A holder who turns pinning on gets a record whose root
 * is derived from a new recovery phrase, and whose genesis pins every phone
 * of theirs by the keys it published; until every phone has published its
 * keys, pinning does not turn on. The record reaches the other phones through
 * the registry. From then on:
 *
 * - Changing the phrase: an enrolled phone signs a move_root to the new
 *   phrase's root, with its approval key (Face ID), before the new phrase is
 *   registered. Any enrolled phone may, so a holder who lost the phrase can
 *   still replace it.
 * - Adding a phone: the new phone makes its keys and shows their public halves
 *   in its pairing code; the old phone signs an add_device for them and sends
 *   the record with the rest of the wallet. When it cannot be signed, nothing
 *   is sent.
 * - Removing a phone, another or this one: this phone signs a remove_device.
 *   When this phone cannot, the recovery phrase's root signs it instead; the
 *   removal does not go ahead without the record.
 * - Recovering with the phrase: the typed phrase derives the root, which
 *   removes every enrolled phone and adds this one. A phrase that is not the
 *   record's current root signs nothing.
 * - Approving as the holder: this phone checks the request names its holder,
 *   at a head on its winning line, with this phone enrolled, rebuilds the text
 *   from the checked binding, and signs it with its approval key.
 *
 * The phrase and the root derived from it are held only for the moment they
 * sign, and cleared at once; nothing here stores either. A wallet without a
 * record is untouched by all of it.
 */

import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';

import {
    cleanHolderKeys,
    ensureDevice,
    setHolderDeviceId,
    setHolderKeys,
    syncRegistry,
    type PairingHolderKeys,
    type Registry
} from '@/services/devices';
import {
    applyStatement,
    deriveHolderRoot,
    deviceId as deviceIdOf,
    type DeviceEntry,
    holderApprovalText,
    type HolderBindingInput,
    holderId as holderIdOf,
    type HolderStatement,
    type RecordState,
    resolveRecord,
    signAsDevice,
    signAsRoot,
    type SignedStatement,
    statementText
} from '@/services/holder-record';
import {
    addStatements,
    holderApprovalFor,
    type HolderDevice,
    loadHolderAliases,
    loadHolderDevice,
    loadHolderRecord,
    localResolution,
    saveHolderAliases,
    saveHolderDevice
} from '@/services/holder-store';
import { fetchRecord, publishStatements } from '@/services/holder-transport';
import { establishPhraseWithBackup, type PhraseCeremony, type PhraseStep } from '@/services/sovereign';
import type { VaultApprovalRequest } from '@/services/vault-approval-api';
import { checkV2 } from '@/services/vault-approval-v2';
import type { VaultOp } from '@/services/vault-binding';
import { base64urlToBytes, bytesToBase64url, bytesToHex, hexToBytes } from '@/utils/encoding';

import * as NativeKeys from '../../modules/native-keys/src/index';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

const HEX64 = /^[0-9a-f]{64}$/;

export { isApprovalCancelled } from '../../modules/native-keys/src/index';

/**
 * Why a holder flow stopped. `reason` is stable; `message` is for people.
 * `phones` names the holder's phones that are not ready, for `phones-not-ready`.
 */
export class HolderError extends Error {
    constructor(
        public readonly reason:
            | 'has-record'
            | 'not-enrolled'
            | 'removed-phone'
            | 'not-holder-approval'
            | 'phones-not-ready'
            | 'needs-phrase'
            | 'wrong-phrase'
            | 'new-phone-no-keys',
        message: string,
        public readonly phones: string[] = []
    ) {
        super(message);
        this.name = 'HolderError';
    }
}

const now = () => Math.floor(Date.now() / 1000);
const utf8 = (s: string) => new TextEncoder().encode(s);

// ---------------------------------------------------------------- this phone

/**
 * This phone's approval and receive keys, made on first use. Their aliases
 * follow this phone's id, which a wipe replaces, so a new wallet on the same
 * phone never meets the keys of the last one.
 */
export async function ensureHolderDevice(): Promise<HolderDevice> {
    const held = await loadHolderDevice();
    if (held) return held;
    const me = await ensureDevice();
    const aliases = (await loadHolderAliases()) ?? {
        approval: `privasys-approval-${me.id}`,
        receive: `privasys-receive-${me.id}`
    };
    await saveHolderAliases(aliases);
    const approval = await NativeKeys.generateApprovalKey(aliases.approval);
    const receive = await NativeKeys.generateReceiveKey(aliases.receive);
    const approvalKey = bytesToHex(base64urlToBytes(approval.publicKey));
    const device: HolderDevice = {
        deviceId: deviceIdOf(hexToBytes(approvalKey)),
        approvalKey,
        receiveKey: bytesToHex(base64urlToBytes(receive.publicKey)),
        aliases
    };
    await saveHolderDevice(device);
    await setHolderKeys({ approvalKey: device.approvalKey, receiveKey: device.receiveKey });
    return device;
}

/**
 * At start-up: make this phone's approval and receive keys if it has none (no
 * Face ID is needed to make them), and publish their public halves in its own
 * registry entry, for the next sync to carry to the holder's other phones. A
 * phone that cannot make them (no biometric or passcode set, or an Android
 * before 12) publishes none. Quiet, and never throws.
 */
export async function publishHolderKeys(): Promise<void> {
    try {
        const d = await ensureHolderDevice();
        await setHolderKeys({ approvalKey: d.approvalKey, receiveKey: d.receiveKey });
    } catch (e: any) {
        console.log('[holder] this phone publishes no approval keys:', e?.message ?? e);
    }
}

function entryOf(device: { deviceId: string; approvalKey: string; receiveKey: string }): DeviceEntry {
    return { deviceId: device.deviceId, approvalKey: device.approvalKey, receiveKey: device.receiveKey, attestation: null };
}

/** The native approval key as the signer the record library takes: DER over SHA-256 of the bytes. */
function phoneSigner(device: HolderDevice, reason: string): (bytes: Uint8Array) => Promise<Uint8Array> {
    return async (bytes) =>
        base64urlToBytes((await NativeKeys.signApproval(device.aliases.approval, bytesToBase64url(bytes), reason)).signature);
}

/** What this phone knows of its holder: the record's state, and whether this phone is enrolled in it. */
export interface PinnedHolder {
    holderId: string;
    state: RecordState;
    device: HolderDevice | null;
    enrolled: boolean;
}

/** This phone's holder, or null when it holds no record (pinning is off). */
export async function pinnedHolder(): Promise<PinnedHolder | null> {
    const local = await localResolution();
    if (!local?.resolution.state) return null;
    const device = await loadHolderDevice();
    return {
        holderId: local.holderId,
        state: local.resolution.state,
        device,
        enrolled: !!device && local.resolution.state.devices.has(device.deviceId)
    };
}

/** The enrolled phone this one is, with the record's state; null when it is not enrolled. */
async function enrolledHere(): Promise<{ holderId: string; state: RecordState; device: HolderDevice } | null> {
    const h = await pinnedHolder();
    return h && h.enrolled && h.device ? { holderId: h.holderId, state: h.state, device: h.device } : null;
}

/** Keep statements on this phone, and send them on to the holder's other phones. */
async function commit(holderId: string, statements: SignedStatement[], session?: string): Promise<RecordState> {
    const { state } = await addStatements(holderId, statements);
    await publishStatements(holderId, statements, session);
    return state;
}

/** The header of the next statement on a state. */
function header(state: RecordState, signer: string) {
    return {
        holderId: state.holderId,
        seq: state.seq + 1,
        prev: state.head,
        rootEpoch: state.rootEpoch,
        signer,
        issuedAt: now()
    };
}

// ---------------------------------------------------------------- turning pinning on

/** Whether a hex key is a SEC1 uncompressed point on P-256. */
function isP256(hex: string): boolean {
    try {
        p256.Point.fromHex(hex).assertValidity();
        return true;
    } catch {
        return false;
    }
}

/**
 * The phones a genesis enrols: every phone the registry lists, each by the
 * keys it published, this one by its own; sorted by device_id as the record
 * requires. Throws `phones-not-ready`, naming them, when any phone has not
 * published keys that hold.
 */
export function genesisDevices(reg: Registry, here: HolderDevice, thisPhoneId: string): DeviceEntry[] {
    const byId = new Map<string, DeviceEntry>([[here.deviceId, entryOf(here)]]);
    const notReady: string[] = [];
    for (const d of reg.devices) {
        if (d.id === thisPhoneId || reg.revoked.includes(d.id)) continue;
        const keys = cleanHolderKeys(d.holderKeys);
        if (!keys || !isP256(keys.approvalKey) || !isP256(keys.receiveKey)) {
            notReady.push(d.name);
            continue;
        }
        const id = deviceIdOf(hexToBytes(keys.approvalKey));
        byId.set(id, entryOf({ deviceId: id, ...keys }));
    }
    if (notReady.length > 0) {
        throw new HolderError('phones-not-ready', 'every phone must open the updated wallet before pinning can be turned on', notReady);
    }
    return [...byId.values()].sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));
}

/**
 * Turn pinning on, for a holder with no record: make this phone's keys, read
 * the registry for the keys every other phone published, then make a new
 * recovery phrase through the usual ceremony. Before that phrase is
 * registered, its root signs a genesis naming itself and every phone of the
 * holder, and is cleared. When any phone has not published its keys, nothing
 * is signed and no phrase is made: `phones-not-ready` names those phones.
 * The genesis goes to the other phones through the registry. Returns the
 * ceremony's result: the phrase to show, as every phrase is shown.
 *
 * Another phone may have turned pinning on since this one last synced: the
 * registry sync in genesisStep then brings its record here, and nothing is
 * minted (`has-record`). Without that check this phone made a second phrase,
 * which replaced the first at privasys.id (2026-11-30).
 */
export async function turnOnPinning(sessionToken: string, pairwiseSeedHex: string | null): Promise<PhraseCeremony> {
    if (await loadHolderRecord()) throw new HolderError('has-record', 'pinning is already on');
    const step = await genesisStep(sessionToken);
    if (await loadHolderRecord()) throw new HolderError('has-record', 'pinning is already on');
    return establishPhraseWithBackup(sessionToken, null, pairwiseSeedHex, step);
}

/**
 * The step that starts a holder record with a new phrase: its root signs a
 * genesis naming itself and every phone of the holder, by the keys each one
 * published. Throws `phones-not-ready` when a phone has published none.
 */
async function genesisStep(sessionToken: string): Promise<PhraseStep> {
    const device = await ensureHolderDevice();
    const me = await ensureDevice();
    const devices = genesisDevices(await syncRegistry(sessionToken), device, me.id);
    const step: PhraseStep = async (phrase) => {
        const root = deriveHolderRoot(phrase);
        let genesis: SignedStatement;
        let holderId: string;
        try {
            holderId = holderIdOf(root.publicKey);
            const text = statementText({
                kind: 'genesis',
                holderId,
                seq: 0,
                prev: null,
                rootEpoch: 0,
                signer: 'root',
                rootPub: bytesToHex(root.publicKey),
                devices,
                issuedAt: now()
            });
            genesis = { text, signature: signAsRoot(text, root.secretKey) };
        } finally {
            root.secretKey.fill(0);
        }
        return async () => {
            await addStatements(holderId, [genesis]);
            await setHolderDeviceId(device.deviceId);
            await publishStatements(holderId, [genesis], sessionToken);
        };
    };
    return step;
}

// ---------------------------------------------------------------- changing the phrase

/**
 * The step every phrase ceremony takes. Pinning is the default: with a record,
 * this phone signs a move_root to the new phrase's root with its approval key,
 * showing `reason`; with none, the new phrase starts the record, enrolling
 * every phone of the holder (genesisStep). Undefined, and the ceremony runs as
 * it does without pinning, when this phone holds a record it is not enrolled
 * in, or when a record cannot be started yet (a phone has not published its
 * keys, this phone cannot make them, or no session is given): Home then offers
 * to turn pinning on.
 */
export async function holderPhraseStep(reason: string, sessionToken?: string): Promise<PhraseStep | undefined> {
    let here = await enrolledHere();
    if (!here && sessionToken) {
        // A record another phone started may not have reached this one yet:
        // take it first, so the new phrase moves it instead of starting another.
        await syncRegistry(sessionToken).catch((e: any) => console.warn('[holder] the registry was not reached:', e?.message ?? e));
        here = await enrolledHere();
    }
    if (!here) {
        if (await loadHolderRecord()) {
            console.warn('[holder] this phone is not enrolled; the new phrase does not move the record');
            return undefined;
        }
        if (!sessionToken) return undefined;
        try {
            return await genesisStep(sessionToken);
        } catch (e: any) {
            console.warn('[holder] the new phrase does not start a record yet:', e?.message ?? e);
            return undefined;
        }
    }
    return async (phrase) => {
        const root = deriveHolderRoot(phrase);
        const newRootPub = bytesToHex(root.publicKey);
        root.secretKey.fill(0);
        const current = await enrolledHere();
        if (!current) throw new HolderError('not-enrolled', 'this phone is no longer enrolled in the holder record');
        const text = statementText({
            ...header(current.state, current.device.deviceId),
            kind: 'move_root',
            newRootPub,
            newRootEpoch: current.state.rootEpoch + 1,
            sealed: null
        });
        const signed = { text, signature: await signAsDevice(text, phoneSigner(current.device, reason)) };
        applyStatement(current.state, signed);
        return async () => {
            await commit(current.holderId, [signed]);
        };
    };
}

// ---------------------------------------------------------------- adding a phone

/**
 * On the new phone, for its pairing code: its approval and receive public
 * keys (base64url). Null when this phone cannot make them (no biometric or
 * passcode set, or an Android before 12); it is then added without being
 * pinned, and can approve nothing as the holder.
 */
export async function pairingHolderKeys(): Promise<PairingHolderKeys | null> {
    try {
        const d = await ensureHolderDevice();
        return {
            approvalKey: bytesToBase64url(hexToBytes(d.approvalKey)),
            receiveKey: bytesToBase64url(hexToBytes(d.receiveKey))
        };
    } catch (e: any) {
        console.warn('[holder] this phone could not make its approval keys:', e?.message ?? e);
        return null;
    }
}

/** The record as it travels to a new phone. */
export interface HolderTransfer {
    holderId: string;
    statements: SignedStatement[];
}

/**
 * On the old phone, before it sends the wallet: when the holder has a record,
 * sign an add_device for the new phone's keys with this phone's approval key,
 * showing `reason`. Returns the record to send with it, and what to keep once
 * the send went through; null when the holder has no record. Every phone of
 * a pinned holder is in the record, so when the add_device cannot be signed
 * (the new phone has no keys, or this phone is not enrolled) this throws and
 * nothing is sent.
 */
export async function prepareAddDevice(
    keys: PairingHolderKeys | null | undefined,
    reason: string
): Promise<{ transfer: HolderTransfer; commit: () => Promise<void> } | null> {
    const held = await loadHolderRecord();
    if (!held) return null;
    if (!keys) {
        throw new HolderError(
            'new-phone-no-keys',
            'the new phone cannot make approval keys (it needs Face ID, a fingerprint or a passcode set), so it cannot join a wallet with pinned keys'
        );
    }
    const here = await enrolledHere();
    if (!here) throw new HolderError('not-enrolled', 'this phone is not enrolled in the holder record, so it cannot add a phone');
    const approvalKey = bytesToHex(base64urlToBytes(keys.approvalKey));
    const added = entryOf({
        deviceId: deviceIdOf(hexToBytes(approvalKey)),
        approvalKey,
        receiveKey: bytesToHex(base64urlToBytes(keys.receiveKey))
    });
    // Refused before the holder is asked for Face ID: the record would not take it.
    if (here.state.devices.has(added.deviceId) || here.state.removed.has(added.deviceId)) {
        throw new Error('the new phone’s keys are already in the holder record');
    }
    const text = statementText({ ...header(here.state, here.device.deviceId), kind: 'add_device', device: added });
    const signed = { text, signature: await signAsDevice(text, phoneSigner(here.device, reason)) };
    applyStatement(here.state, signed);
    return {
        transfer: { holderId: here.holderId, statements: [...held.statements, signed] },
        commit: async () => {
            await commit(here.holderId, [signed]);
        }
    };
}

/**
 * On the new phone, as it installs the wallet: keep the record it was sent,
 * and note this phone's device_id in the registry when the record enrols it.
 */
export async function adoptHolderRecord(transfer: HolderTransfer): Promise<void> {
    if (!HEX64.test(transfer.holderId) || !Array.isArray(transfer.statements)) {
        throw new Error('the holder record that arrived is not well formed');
    }
    const { state } = await addStatements(transfer.holderId, transfer.statements);
    const device = await loadHolderDevice();
    if (device && state.devices.has(device.deviceId)) await setHolderDeviceId(device.deviceId);
}

// ---------------------------------------------------------------- removing a phone

/**
 * Sign a remove_device for a phone of the record and keep it. `target` is the
 * phone's device_id in the record: another phone's, or this phone's own when
 * it leaves. This phone signs with its approval key, showing `reason`; with
 * `phrase`, the root derived from it signs instead ({@link removeWithPhrase}).
 * Returns whether it signed: not when the holder has no record or the record
 * does not hold that phone. When the record holds it and this phone cannot
 * sign (it is not enrolled), this throws `needs-phrase`, so that no phone
 * leaves the wallet while the record still names it. A dismissed Face ID
 * throws.
 */
export async function removeFromRecord(target: string | undefined, reason: string, phrase?: string): Promise<boolean> {
    const held = await loadHolderRecord();
    if (!held) return false;
    if (!target || !HEX64.test(target)) {
        console.warn('[holder] the phone removed has no device_id in the record known here; the record does not hold it');
        return false;
    }
    const state = resolveRecord(held.holderId, held.statements).state;
    if (!state?.devices.has(target)) return false;
    if (phrase !== undefined) return removeWithPhrase(target, phrase);
    const here = await enrolledHere();
    if (!here) {
        throw new HolderError('needs-phrase', 'this phone is not enrolled in the holder record: the recovery phrase must sign the removal');
    }
    const text = statementText({ ...header(here.state, here.device.deviceId), kind: 'remove_device', deviceId: target });
    const signed = { text, signature: await signAsDevice(text, phoneSigner(here.device, reason)) };
    await commit(here.holderId, [signed]);
    return true;
}

/**
 * Sign a remove_device for a phone of the record with the root derived from a
 * typed recovery phrase, for when no enrolled phone can. The root is cleared
 * before this returns. A phrase that is not the record's current root signs
 * nothing and throws `wrong-phrase`. Returns whether it signed: not when the
 * holder has no record or the record does not hold that phone.
 */
export async function removeWithPhrase(target: string, phrase: string): Promise<boolean> {
    const held = await loadHolderRecord();
    if (!held || !HEX64.test(target)) return false;
    const state = resolveRecord(held.holderId, held.statements).state;
    if (!state?.devices.has(target)) return false;
    let root: ReturnType<typeof deriveHolderRoot>;
    try {
        root = deriveHolderRoot(phrase);
    } catch {
        throw new HolderError('wrong-phrase', 'this is not a valid recovery phrase');
    }
    let signed: SignedStatement;
    try {
        if (bytesToHex(root.publicKey) !== state.rootPub) {
            throw new HolderError('wrong-phrase', 'this phrase is not the current recovery phrase of the holder record');
        }
        const text = statementText({ ...header(state, 'root'), kind: 'remove_device', deviceId: target });
        signed = { text, signature: signAsRoot(text, root.secretKey) };
    } finally {
        root.secretKey.fill(0);
    }
    await commit(held.holderId, [signed]);
    return true;
}

/** This phone's own device_id in the record, for it to remove itself. */
export async function ownHolderDeviceId(): Promise<string | undefined> {
    return (await loadHolderDevice())?.deviceId;
}

// ---------------------------------------------------------------- recovering with the phrase

/** What a phrase recovery did to the holder record. */
export type HolderRecovery =
    /** No record was found for this holder. */
    | 'none'
    /** The phrase's root removed the other phones and enrolled this one. */
    | 'recovered'
    /** The phrase is not the record's current root: nothing was signed. */
    | 'wrong-phrase';

/**
 * After a phrase recovery, while the typed phrase is still in hand: find the
 * holder's record (by the holder_id the backup named, this phone's own, or the
 * phrase's own root), and if the phrase is its current root, sign with that
 * root a remove_device of every enrolled phone and an add_device of this
 * phone with its own keys. The root is cleared before this returns.
 */
export async function recoverHolder(phrase: string, holderIdHint?: string | null): Promise<HolderRecovery> {
    const root = deriveHolderRoot(phrase);
    try {
        const rootPub = bytesToHex(root.publicKey);
        const candidates = [...new Set([holderIdHint, (await loadHolderRecord())?.holderId, holderIdOf(root.publicKey)])].filter(
            (h): h is string => typeof h === 'string' && HEX64.test(h)
        );
        let found: { holderId: string; state: RecordState; statements: SignedStatement[] } | null = null;
        for (const holderId of candidates) {
            const statements = await fetchRecord(holderId);
            const state = statements?.length ? resolveRecord(holderId, statements).state : null;
            if (statements && state) {
                found = { holderId, state, statements };
                break;
            }
        }
        if (!found) return 'none';
        if (found.state.rootPub !== rootPub) return 'wrong-phrase';

        const device = await ensureHolderDevice();
        if (found.state.removed.has(device.deviceId)) {
            throw new HolderError('removed-phone', 'this phone was removed from the holder record; clear the wallet and recover again');
        }
        let state = found.state;
        const out: SignedStatement[] = [];
        const sign = (s: HolderStatement) => {
            const text = statementText(s);
            const signed = { text, signature: signAsRoot(text, root.secretKey) };
            state = applyStatement(state, signed);
            out.push(signed);
        };
        for (const id of [...state.devices.keys()].sort()) {
            if (id !== device.deviceId) sign({ ...header(state, 'root'), kind: 'remove_device', deviceId: id });
        }
        if (!state.devices.has(device.deviceId)) sign({ ...header(state, 'root'), kind: 'add_device', device: entryOf(device) });
        if (out.length > 0) {
            const { state: kept } = await addStatements(found.holderId, [...found.statements, ...out], true);
            await publishStatements(found.holderId, out);
            if (!kept.devices.has(device.deviceId)) throw new Error('the holder record did not take this phone');
        } else {
            await addStatements(found.holderId, found.statements, true);
        }
        await setHolderDeviceId(device.deviceId);
        return 'recovered';
    } finally {
        root.secretKey.fill(0);
    }
}

// ---------------------------------------------------------------- approving as the holder

/** Whether a vault approval names a holder as its approver, rather than an issuer's subject. */
export function isHolderApproval(req: Pick<VaultApprovalRequest, 'summary'>): boolean {
    return HEX64.test(String(req.summary.binding?.approver ?? ''));
}

/**
 * Approve a vault operation as the holder. The request goes through the same
 * check as the card's (binding v2 rebuilt from its fields, and the vaults
 * named); then this phone checks the binding names its holder, at a head on
 * its winning line, with this phone enrolled. The text is rebuilt from the
 * checked binding, signed with the approval key (a fresh Face ID showing
 * `reason`), and posted with the record's statements after that head.
 */
export async function approveAsHolder(req: VaultApprovalRequest, reason: string, nowSec: number = now()): Promise<void> {
    const checked = checkV2(req.vault_op, req.summary, nowSec);
    const b = req.summary.binding;
    if (!checked?.holder || !b) throw new HolderError('not-holder-approval', 'the approval is not a holder approval that holds');
    const { holderId, holderHead } = checked.holder;
    const { device, tail } = await holderApprovalFor(holderId, holderHead);
    const input: HolderBindingInput = {
        members: checked.members,
        op: b.op as VaultOp,
        handle: b.handle,
        target: b.target === '-' || b.target === '' ? undefined : b.target,
        policyVersion: b.policy_version,
        nonce: b.nonce,
        exp: b.exp,
        holderId,
        holderHead
    };
    const text = holderApprovalText(input);
    // The text signed is the one the request's capability names, and nothing else.
    if (bytesToBase64url(sha256(utf8(text))) !== req.vault_op) {
        throw new HolderError('not-holder-approval', 'the approval asks to sign something other than the operation shown');
    }
    const { signature } = await NativeKeys.signApproval(device.aliases.approval, bytesToBase64url(utf8(text)), reason);
    const res = await fetch(`${IDP_BASE}/fido2/vault-approval/holder-complete?challenge=${encodeURIComponent(req.vault_op)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            device_id: device.deviceId,
            signature,
            statements: tail.map((s) => ({ text: s.text, signature: s.signature }))
        })
    });
    if (!res.ok) throw new Error(`approve failed (${res.status}): ${await res.text()}`);
}
