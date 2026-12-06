// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pinned wallet keys: what the holder's phones sign in the holder record, and
 * a holder's approval of a vault operation.
 *
 * Every phone of a pinned holder is in the holder record. Each phone makes its
 * approval and receive keys at start-up and publishes their public halves in
 * the device registry. The record's root is derived from the wallet's data
 * root, which every phone of the holder holds and the encrypted backup
 * carries (holder-record/root), and is used only after the phone's unlock.
 * Turning pinning on signs a genesis with it that pins every phone of the
 * holder by the keys it published; until every phone has published its keys,
 * pinning does not turn on. The record reaches the other phones through the
 * registry. From then on:
 *
 * - Changing the phrase: nothing here. The phrase only wraps the backup, so
 *   the root, and what vaults know of it, stay as they are.
 * - Adding a phone: the new phone makes its keys and shows their public halves
 *   in its pairing code; the old phone signs an add_device for them and sends
 *   the record with the rest of the wallet. When it cannot be signed, nothing
 *   is sent.
 * - Removing a phone, another or this one: an enrolled phone signs a
 *   remove_device; any other phone of the holder signs it with the root. The
 *   removal does not go ahead without the record.
 * - Recovering with the phrase: the phrase opens the backup, which restores
 *   the data root and so the root, which removes every enrolled phone and adds
 *   this one.
 * - Approving as the holder: this phone checks the request names its holder,
 *   at a head on its winning line, with this phone enrolled, rebuilds the text
 *   from the checked binding, and signs it with its approval key.
 *
 * The root is derived only for the moment it signs, and cleared at once. A
 * wallet without a record is untouched by all of it.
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
    holderRootFromDataRoot,
    type HolderRootKey,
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
import { freshBiometric } from '@/services/biometrics';
import { ensureDataRoot } from '@/services/sovereign';
import type { VaultApprovalRequest } from '@/services/vault-approval-api';
import { checkV2 } from '@/services/vault-approval-v2';
import type { VaultOp } from '@/services/vault-binding';
import { base64urlToBytes, bytesToBase64url, bytesToHex, hexToBytes } from '@/utils/encoding';

import * as NativeKeys from '../../modules/native-keys/src/index';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

const HEX64 = /^[0-9a-f]{64}$/;

import { APPROVAL_CANCELLED } from '../../modules/native-keys/src/index';
import i18next from 'i18next';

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
            | 'other-root'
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
 * The holder's root, derived from the wallet's data root, after the phone's
 * own unlock check (a fresh Face ID or fingerprint, or the passcode on a phone
 * without them), showing `reason`. The secret is cleared once `use` returns.
 * A dismissed check throws, as a dismissed approval does (isApprovalCancelled).
 */
async function withRoot<T>(reason: string, use: (root: HolderRootKey) => T | Promise<T>): Promise<T> {
    if (!(await freshBiometric(reason, i18next.t('common.cancel')))) {
        throw Object.assign(new Error('the holder did not unlock'), { code: APPROVAL_CANCELLED });
    }
    const root = holderRootFromDataRoot(await ensureDataRoot());
    try {
        return await use(root);
    } finally {
        root.secretKey.fill(0);
    }
}

/**
 * Turn pinning on, for a holder with no record: make this phone's keys, read
 * the registry for the keys every other phone published, and sign with the
 * root, after the phone's unlock showing `reason`, a genesis naming every
 * phone of the holder. The recovery phrase is not touched: the root comes from
 * the data root, which the backup already carries. When any phone has not
 * published its keys, nothing is signed: `phones-not-ready` names those
 * phones. The genesis goes to the other phones through the registry.
 *
 * Another phone may have turned pinning on since this one last synced: the
 * registry sync brings its record here first, and nothing is signed
 * (`has-record`).
 */
export async function turnOnPinning(sessionToken: string, reason: string): Promise<void> {
    if (await loadHolderRecord()) throw new HolderError('has-record', 'pinning is already on');
    const device = await ensureHolderDevice();
    const me = await ensureDevice();
    const devices = genesisDevices(await syncRegistry(sessionToken), device, me.id);
    if (await loadHolderRecord()) throw new HolderError('has-record', 'pinning is already on');
    const { holderId, genesis } = await withRoot(reason, (root) => {
        const holderId = holderIdOf(root.publicKey);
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
        return { holderId, genesis: { text, signature: signAsRoot(text, root.secretKey) } };
    });
    await addStatements(holderId, [genesis]);
    await setHolderDeviceId(device.deviceId);
    await publishStatements(holderId, [genesis], sessionToken);
}

/**
 * Turn pinning on when it is off and can be, quietly: pinning is the default,
 * and a wallet that has just been set up or recovered starts its record here.
 * Nothing is signed when another phone has not published its keys, or the
 * holder dismisses the unlock: Home then offers it. Never throws.
 */
export async function startPinningIfOff(sessionToken: string, reason: string): Promise<void> {
    try {
        if (await loadHolderRecord()) return;
        await turnOnPinning(sessionToken, reason);
    } catch (e: any) {
        console.log('[holder] pinning is not on yet:', e?.message ?? e);
    }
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
 * it leaves. An enrolled phone signs with its approval key; any other phone of
 * the holder signs with the root, after its unlock. Either shows `reason`.
 * Returns whether it signed: not when the holder has no record or the record
 * does not hold that phone. A dismissed Face ID throws.
 */
export async function removeFromRecord(target: string | undefined, reason: string): Promise<boolean> {
    const held = await loadHolderRecord();
    if (!held) return false;
    if (!target || !HEX64.test(target)) {
        console.warn('[holder] the phone removed has no device_id in the record known here; the record does not hold it');
        return false;
    }
    const state = resolveRecord(held.holderId, held.statements).state;
    if (!state?.devices.has(target)) return false;
    const here = await enrolledHere();
    if (here) {
        const text = statementText({ ...header(here.state, here.device.deviceId), kind: 'remove_device', deviceId: target });
        const signed = { text, signature: await signAsDevice(text, phoneSigner(here.device, reason)) };
        await commit(here.holderId, [signed]);
        return true;
    }
    const signed = await withRoot(reason, (root) => {
        if (bytesToHex(root.publicKey) !== state.rootPub) {
            throw new HolderError('other-root', 'this wallet’s root is not the root of the holder record it holds');
        }
        const text = statementText({ ...header(state, 'root'), kind: 'remove_device', deviceId: target });
        return { text, signature: signAsRoot(text, root.secretKey) };
    });
    await commit(held.holderId, [signed]);
    return true;
}

/** This phone's own device_id in the record, for it to remove itself. */
export async function ownHolderDeviceId(): Promise<string | undefined> {
    return (await loadHolderDevice())?.deviceId;
}

// ---------------------------------------------------------------- enrolling this phone

/**
 * Enrol this phone in the holder record it holds but is not in: a phone of the
 * holder that got the record through the device registry after pinning was
 * turned on elsewhere, before it had published its keys. The holder's root,
 * which every phone of the holder holds, signs an add_device of this phone's
 * keys, after the phone's unlock showing `reason`. No other phone is touched.
 * Refused for a phone the record removed: only a phrase recovery brings it back.
 */
export async function enrolThisPhone(reason: string, session?: string): Promise<void> {
    const held = await pinnedHolder();
    if (!held) throw new HolderError('not-enrolled', 'this phone holds no holder record');
    if (held.enrolled) return;
    await withRoot(reason, async (root) => {
        const local = await loadHolderRecord();
        const state = local && local.holderId === held.holderId ? resolveRecord(local.holderId, local.statements).state : null;
        if (!local || !state) throw new HolderError('not-enrolled', 'this phone holds no holder record');
        if (state.rootPub !== bytesToHex(root.publicKey)) {
            throw new HolderError('other-root', 'this wallet’s root is not the root of the holder record it holds');
        }
        const device = await ensureHolderDevice();
        if (state.removed.has(device.deviceId)) {
            throw new HolderError('removed-phone', 'this phone was removed from the holder record; only a phrase recovery brings it back');
        }
        if (state.devices.has(device.deviceId)) return;
        const text = statementText({ ...header(state, 'root'), kind: 'add_device', device: entryOf(device) });
        const signed = { text, signature: signAsRoot(text, root.secretKey) };
        const { state: kept } = await addStatements(local.holderId, [signed]);
        if (!kept.devices.has(device.deviceId)) throw new Error('the holder record did not take this phone');
        await setHolderDeviceId(device.deviceId);
        await publishStatements(local.holderId, [signed], session);
    });
}

// ---------------------------------------------------------------- recovering with the phrase

/** What a phrase recovery did to the holder record. */
export type HolderRecovery =
    /** No record was found for this holder. */
    | 'none'
    /** The root removed the other phones and enrolled this one. */
    | 'recovered'
    /** The record's root is not this wallet's: nothing was signed. */
    | 'other-root';

/**
 * After a phrase recovery has restored the data root from the backup: find
 * the holder's record (by the holder_id the backup named, this phone's own, or
 * the root's own), and if this wallet's root is its root, sign with it, after
 * the phone's unlock showing `reason`, a remove_device of every enrolled phone
 * and an add_device of this phone with its own keys.
 */
export async function recoverHolder(holderIdHint: string | null | undefined, reason: string): Promise<HolderRecovery> {
    return withRoot(reason, async (root) => {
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
        if (found.state.rootPub !== rootPub) return 'other-root';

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
        return 'recovered' as const;
    });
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
