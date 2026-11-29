// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pinned wallet keys: what the holder's phones sign in the holder record, and
 * a holder's approval of a vault operation.
 *
 * A holder who turns pinning on gets a record whose root is derived from a new
 * recovery phrase, and every phone of theirs is pinned in it by its approval
 * key. From then on:
 *
 * - Changing the phrase: an enrolled phone signs a move_root to the new
 *   phrase's root, with its approval key (Face ID), before the new phrase is
 *   registered. Any enrolled phone may, so a holder who lost the phrase can
 *   still replace it.
 * - Adding a phone: the new phone makes its keys and shows their public halves
 *   in its pairing code; the old phone signs an add_device for them and sends
 *   the record with the rest of the wallet.
 * - Removing a phone, another or this one: this phone signs a remove_device.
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

import { sha256 } from '@noble/hashes/sha2.js';

import { ensureDevice, setHolderDeviceId, type PairingHolderKeys } from '@/services/devices';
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

/** Why a holder flow stopped. `reason` is stable; `message` is for people. */
export class HolderError extends Error {
    constructor(
        public readonly reason: 'has-record' | 'not-enrolled' | 'removed-phone' | 'not-holder-approval',
        message: string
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
    return device;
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

/** Keep statements on this phone, and send them on. */
async function commit(holderId: string, statements: SignedStatement[]): Promise<RecordState> {
    const { state } = await addStatements(holderId, statements);
    await publishStatements(holderId, statements);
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

/**
 * Turn pinning on, for a holder with no record: make this phone's keys, then a
 * new recovery phrase through the usual ceremony. Before that phrase is
 * registered, its root signs a genesis naming itself and this phone, and is
 * cleared. Returns the ceremony's result: the phrase to show, as every phrase
 * is shown.
 */
export async function turnOnPinning(sessionToken: string, pairwiseSeedHex: string | null): Promise<PhraseCeremony> {
    if (await loadHolderRecord()) throw new HolderError('has-record', 'pinning is already on');
    const device = await ensureHolderDevice();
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
                devices: [entryOf(device)],
                issuedAt: now()
            });
            genesis = { text, signature: signAsRoot(text, root.secretKey) };
        } finally {
            root.secretKey.fill(0);
        }
        return async () => {
            await commit(holderId, [genesis]);
            await setHolderDeviceId(device.deviceId);
        };
    };
    return establishPhraseWithBackup(sessionToken, null, pairwiseSeedHex, step);
}

// ---------------------------------------------------------------- changing the phrase

/**
 * The step a phrase change takes when this phone holds a record: before the
 * new phrase is registered, this phone signs a move_root to its root with
 * its approval key, showing `reason`. Undefined when there is no record, so
 * the ceremony runs exactly as it does without pinning, and when this phone
 * is not enrolled, since only an enrolled phone or the root may move the root.
 */
export async function holderPhraseStep(reason: string): Promise<PhraseStep | undefined> {
    const here = await enrolledHere();
    if (!here) {
        if (await loadHolderRecord()) console.warn('[holder] this phone is not enrolled; the new phrase does not move the record');
        return undefined;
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
 * the send went through; null when the holder has no record. The new phone is
 * not pinned (the record goes without a statement) when it has no keys or
 * this phone is not enrolled.
 */
export async function prepareAddDevice(
    keys: PairingHolderKeys | null | undefined,
    reason: string
): Promise<{ transfer: HolderTransfer; commit: () => Promise<void> } | null> {
    const held = await loadHolderRecord();
    if (!held) return null;
    const here = await enrolledHere();
    if (!keys || !here) {
        console.warn('[holder] the new phone is sent the record without being pinned in it');
        return { transfer: { holderId: held.holderId, statements: held.statements }, commit: async () => undefined };
    }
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
 * Sign a remove_device for a phone of the record, with this phone's approval
 * key, showing `reason`, and keep it. `target` is the phone's device_id in the
 * record: another phone's, or this phone's own when it leaves. Returns whether
 * it signed: not when the holder has no record or the phone is not enrolled
 * in it. A removal this phone cannot sign (its device_id is not known here,
 * or this phone is not enrolled) is logged and left to another phone or the
 * phrase; the rest of the removal still runs. A dismissed Face ID throws.
 */
export async function removeFromRecord(target: string | undefined, reason: string): Promise<boolean> {
    const held = await loadHolderRecord();
    if (!held) return false;
    if (!target || !HEX64.test(target)) {
        console.warn('[holder] the phone removed has no device_id in the record known here; the record keeps it');
        return false;
    }
    const state = resolveRecord(held.holderId, held.statements).state;
    if (!state?.devices.has(target)) return false;
    const here = await enrolledHere();
    if (!here) {
        console.warn('[holder] this phone is not enrolled, so it cannot remove a phone from the holder record');
        return false;
    }
    const text = statementText({ ...header(here.state, here.device.deviceId), kind: 'remove_device', deviceId: target });
    const signed = { text, signature: await signAsDevice(text, phoneSigner(here.device, reason)) };
    await commit(here.holderId, [signed]);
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
