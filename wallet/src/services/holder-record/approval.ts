// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A holder's approval of a vault operation: the approval text with the
 * holder as approver and the record head the phone stands at, signed by the
 * phone's approval key, and the proof a gated request carries:
 *
 *   "approvals": [{
 *     "approver": {"Approver": <slot>},
 *     "proof": {"Holder": {
 *       "device_id", "holder_head", "nonce", "exp",
 *       "signature",      base64url DER ECDSA P-256 SHA-256 over the text
 *       "statements"      optional record tail, each {text, signature}
 *     }}
 *   }]
 *
 * The vault rebuilds the same text from its own state, the request's
 * members and the proof's fields, and verifies the signature with the key
 * it pinned for that phone.
 */

import { bindingText, type VaultBinding } from '@/services/vault-binding';
import { bytesToBase64url } from '@/utils/encoding';

import { HEX64, utf8 } from './ids';
import type { SignedStatement } from './statement';

/** An approval binding for a holder: everything but the approver and head, which name the holder. */
export type HolderBindingInput = Omit<VaultBinding, 'approver' | 'holderHead'> & {
    holderId: string;
    holderHead: string;
};

/** The exact approval text a phone signs for a holder approval. */
export function holderApprovalText(b: HolderBindingInput): string {
    if (!HEX64.test(b.holderId))
        throw new Error('holder approval: holder_id is not 64 lowercase hex digits');
    if (!HEX64.test(b.holderHead))
        throw new Error('holder approval: holder_head is not 64 lowercase hex digits');
    const { holderId, holderHead, ...rest } = b;
    return bindingText({ ...rest, approver: holderId, holderHead });
}

export interface HolderProof {
    device_id: string;
    holder_head: string;
    nonce: string;
    exp: number;
    signature: string;
    statements?: SignedStatement[];
}

export interface HolderApproval {
    approver: { Approver: number };
    proof: { Holder: HolderProof };
}

/** The proof object, from a binding and the phone's DER signature over its text. */
export function holderProof(
    b: HolderBindingInput,
    device: string,
    derSignature: Uint8Array,
    statements?: SignedStatement[]
): HolderProof {
    if (!HEX64.test(device))
        throw new Error('holder approval: device_id is not 64 lowercase hex digits');
    holderApprovalText(b);
    const proof: HolderProof = {
        device_id: device,
        holder_head: b.holderHead,
        nonce: b.nonce,
        exp: b.exp,
        signature: bytesToBase64url(derSignature)
    };
    if (statements && statements.length > 0)
        proof.statements = statements.map((s) => ({ text: s.text, signature: s.signature }));
    return proof;
}

/** One entry of a request's `approvals`: the policy's approver slot and the proof. */
export function holderApproval(slot: number, proof: HolderProof): HolderApproval {
    if (!Number.isSafeInteger(slot) || slot < 0)
        throw new Error('holder approval: the approver slot is not a whole number');
    return { approver: { Approver: slot }, proof: { Holder: proof } };
}

/**
 * Build the text, have the phone sign it, and return the approval entry.
 * `sign` is the native call to the phone's approval key, behind its own user
 * authentication; it returns a DER ECDSA P-256 signature over SHA-256 of the
 * bytes it is given.
 */
export async function signHolderApproval(
    slot: number,
    b: HolderBindingInput,
    device: string,
    sign: (text: Uint8Array) => Promise<Uint8Array>,
    statements?: SignedStatement[]
): Promise<HolderApproval> {
    const text = holderApprovalText(b);
    const der = await sign(utf8(text));
    return holderApproval(slot, holderProof(b, device, der, statements));
}
