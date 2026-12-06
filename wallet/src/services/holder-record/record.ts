// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A holder record's state, folded from its statements one at a time, with
 * every rule a vault applies:
 *
 * - The first statement is a genesis, signed by the root it names, and the
 *   holder_id is the hash of that root. No other statement is a genesis.
 * - Each later statement is the next seq, names the previous one's hash as
 *   prev, is made at the record's current root epoch, and is signed by a
 *   signer its kind allows ({@link maySign}).
 * - A phone signs with the approval key the record pinned for it; the root
 *   signs with the record's current root key (Ed25519).
 * - A removed phone signs nothing afterwards and cannot be enrolled again.
 * - A move_root raises the epoch by exactly one, and its sealed entries name
 *   only enrolled phones.
 */

import { hexToBytes } from '@/utils/encoding';

import { HEX64, holderId as holderIdOf, textHash } from './ids';
import {
    type DeviceEntry,
    type HolderStatement,
    HolderRecordError,
    parseStatement,
    type SealedEntry,
    type SignedStatement,
    type Signer,
    type StatementKind,
    verifyDeviceSignature,
    verifyRootSignature
} from './statement';

export interface DeviceState {
    /** SEC1 uncompressed P-256, hex. */
    approvalKey: string;
    /** SEC1 uncompressed P-256, hex. */
    receiveKey: string;
    attestation: string | null;
}

export interface RecordState {
    holderId: string;
    /** The current root key, Ed25519, hex. */
    rootPub: string;
    rootEpoch: number;
    /** The enrolled phones, by device_id. */
    devices: Map<string, DeviceState>;
    /** Every phone ever removed: none of them signs again or is enrolled again. */
    removed: Set<string>;
    /** The sealed epoch secrets of the latest move_root, kept opaque; null when none. */
    sealed: SealedEntry[] | null;
    /** hex SHA-256 of the last statement's text. */
    head: string;
    seq: number;
}

function fail(code: string, message: string): never {
    throw new HolderRecordError(code, message);
}

/**
 * Who may move the root: the current root only, as the vaults rule (wire
 * formats §7, since 2026-12-01; enclave-os-holder `extend`). A phone could
 * once move it, and a record a wallet wrote then may hold such a statement:
 * it is refused here as by every vault, with whatever chains on it. This is
 * the one place that rule lives.
 */
export function mayMoveRoot(signer: Signer, _state: RecordState): boolean {
    return signer === 'root';
}

/**
 * Whether a signer may make a statement of a kind on a record in a state.
 * A genesis is the only statement with no state before it, and its root signs
 * it. Adding or removing a phone takes the root or any enrolled phone.
 */
export function maySign(kind: StatementKind, signer: Signer, state: RecordState | null): boolean {
    if (kind === 'genesis') return state === null && signer === 'root';
    if (state === null) return false;
    switch (kind) {
        case 'add_device':
        case 'remove_device':
            return signer === 'root' || state.devices.has(signer);
        case 'move_root':
            return mayMoveRoot(signer, state);
    }
}

function deviceState(d: DeviceEntry): DeviceState {
    return { approvalKey: d.approvalKey, receiveKey: d.receiveKey, attestation: d.attestation };
}

/**
 * The state after one statement, or a {@link HolderRecordError} saying why
 * it does not follow. `state` is left unchanged. `parsed` may be passed when
 * the caller has already parsed the text.
 */
export function applyStatement(
    state: RecordState | null,
    signed: SignedStatement,
    parsed: HolderStatement = parseStatement(signed.text)
): RecordState {
    const s = parsed;
    const head = textHash(signed.text);

    if (s.kind === 'genesis') {
        if (state !== null) fail('not-first', 'a genesis can only start a record');
        if (holderIdOf(hexToBytes(s.rootPub)) !== s.holderId)
            fail('wrong-holder', 'the holder_id is not the hash of the genesis root');
        if (!verifyRootSignature(signed.text, signed.signature, s.rootPub))
            fail('bad-signature', 'the genesis is not signed by its root');
        return {
            holderId: s.holderId,
            rootPub: s.rootPub,
            rootEpoch: 0,
            devices: new Map(s.devices.map((d) => [d.deviceId, deviceState(d)])),
            removed: new Set(),
            sealed: null,
            head,
            seq: 0
        };
    }

    if (state === null) fail('no-genesis', 'a record starts with a genesis');
    if (s.holderId !== state.holderId) fail('wrong-holder', 'the statement is for another holder');
    if (s.seq !== state.seq + 1 || s.prev !== state.head)
        fail('not-next', 'the statement does not follow the head');
    if (s.rootEpoch !== state.rootEpoch)
        fail('wrong-epoch', 'the statement is not at the root epoch of the record');
    if (s.signer !== 'root' && state.removed.has(s.signer))
        fail('removed-signer', 'a removed phone signs nothing');
    if (!maySign(s.kind, s.signer, state))
        fail(
            'signer-not-allowed',
            `${s.signer === 'root' ? 'the root' : 'that phone'} may not sign a ${s.kind}`
        );

    if (s.signer === 'root') {
        if (!verifyRootSignature(signed.text, signed.signature, state.rootPub))
            fail('bad-signature', 'the root signature does not verify');
    } else {
        const signerDevice = state.devices.get(s.signer) as DeviceState;
        if (!verifyDeviceSignature(signed.text, signed.signature, signerDevice.approvalKey)) {
            fail(
                'bad-signature',
                'the signature does not verify with the pinned key of that phone'
            );
        }
    }

    const next: RecordState = {
        ...state,
        devices: new Map(state.devices),
        removed: new Set(state.removed),
        head,
        seq: s.seq
    };
    switch (s.kind) {
        case 'add_device':
            if (next.devices.has(s.device.deviceId))
                fail('already-enrolled', 'that phone is already enrolled');
            if (next.removed.has(s.device.deviceId))
                fail('removed-device', 'holder record: a removed phone is never added back; enrol it as a new phone');
            next.devices.set(s.device.deviceId, deviceState(s.device));
            break;
        case 'remove_device':
            if (!next.devices.has(s.deviceId)) fail('not-enrolled', 'that phone is not enrolled');
            next.devices.delete(s.deviceId);
            next.removed.add(s.deviceId);
            break;
        case 'move_root':
            if (s.newRootEpoch !== state.rootEpoch + 1)
                fail('wrong-epoch', 'a move_root raises the epoch by exactly one');
            if (s.newRootPub === state.rootPub) fail('same-root', 'a move_root names a new root');
            for (const e of s.sealed ?? []) {
                if (!next.devices.has(e.deviceId))
                    fail('not-enrolled', 'a sealed entry names a phone that is not enrolled');
            }
            next.rootPub = s.newRootPub;
            next.rootEpoch = s.newRootEpoch;
            next.sealed = s.sealed;
            break;
    }
    return next;
}

/** The state of a whole line of statements, genesis first. Throws at the first that does not follow. */
export function foldRecord(statements: SignedStatement[]): RecordState {
    let state: RecordState | null = null;
    for (const s of statements) state = applyStatement(state, s);
    if (state === null) fail('no-genesis', 'a record starts with a genesis');
    return state;
}

/** Whether a device_id is a phone enrolled in a state. */
export function isEnrolled(state: RecordState, id: string): boolean {
    return HEX64.test(id) && state.devices.has(id);
}

/** A plain, JSON-friendly view of a state: devices and removals sorted by id. */
export function stateSummary(state: RecordState): {
    holder_id: string;
    root_pub: string;
    root_epoch: number;
    head: string;
    seq: number;
    devices: string[];
    removed: string[];
} {
    return {
        holder_id: state.holderId,
        root_pub: state.rootPub,
        root_epoch: state.rootEpoch,
        head: state.head,
        seq: state.seq,
        devices: [...state.devices.keys()].sort(),
        removed: [...state.removed].sort()
    };
}
