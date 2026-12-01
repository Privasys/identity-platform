// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The vault's holder vectors (wire formats §13.6), replayed through the
 * wallet's holder record, so the head this phone holds is the head a vault
 * holds. The file is the vault's, copied as published:
 * enclave-os-mini/crates/enclave-os-vault/testdata/holder_vectors.json
 * (151b0c5: root lines ordered by receipt, a removed phone never added back, a genesis's phones sorted). Test keys only.
 */

jest.mock('expo-crypto', () => ({ getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n)) }));

import { ed25519 } from '@noble/curves/ed25519.js';

import {
    deviceId,
    holderApprovalText,
    holderId,
    type HolderRecord,
    putStatements,
    resolveRecord,
    textHash,
    verifyHolderApproval,
} from '@/services/holder-record';
import { hexToBytes, bytesToHex } from '@/utils/encoding';

// eslint-disable-next-line @typescript-eslint/no-require-imports
const v = require('./fixtures/vault-holder-vectors.json') as typeof import('./fixtures/vault-holder-vectors.json');

type Step = { statement: { text: string; signature: string }; statement_hash: string; received_at: number; expect: 'accepted' | 'refused'; error_contains: string };
type Approval = { name?: string; device_id: string; holder_head: string; text: string; signature: string; expect: 'accepted' | 'refused'; error_contains: string };

const HOLDER = v.root.holder_id;

/** Put one step on a record, as a vault holding it takes statements, and check the vault's verdict. */
function put(record: HolderRecord | null, step: Step): HolderRecord {
    expect(textHash(step.statement.text)).toBe(step.statement_hash);
    if (record === null) {
        // The genesis: a record starts with it.
        expect(step.expect).toBe('accepted');
        return putStatements(HOLDER, null, [step.statement], step.received_at).record;
    }
    const r = putStatements(HOLDER, record, [step.statement], step.received_at);
    const [res] = r.results;
    if (step.expect === 'accepted') {
        expect(res).toMatchObject({ outcome: expect.stringMatching(/^(extends|outranks|kept)$/) });
        return r.record;
    }
    expect(res?.outcome).toBe('refused');
    expect((res as { message?: string }).message).toContain(step.error_contains);
    return record;
}

function replayRecord(): HolderRecord {
    let record: HolderRecord | null = null;
    for (const step of v.record as Step[]) record = put(record, step);
    return record!;
}

function check(record: HolderRecord, a: Approval) {
    const run = () => verifyHolderApproval(resolveRecord(HOLDER, record.statements), a.device_id, a.holder_head, a.text, a.signature);
    if (a.expect === 'accepted') expect(run).not.toThrow();
    else expect(run).toThrow(a.error_contains);
}

describe("the vault's holder vectors", () => {
    it('derive the same identifiers', () => {
        const pub = ed25519.getPublicKey(hexToBytes(v.root.seed_hex));
        expect(bytesToHex(pub)).toBe(v.root.public_hex);
        expect(holderId(pub)).toBe(HOLDER);
        for (const p of v.phones) expect(deviceId(hexToBytes(p.approval_key_sec1_hex))).toBe(p.device_id);
    });

    it('replay the record to the same head', () => {
        expect(replayRecord().head).toBe(v.head_after_record);
        expect(resolveRecord(HOLDER, replayRecord().statements).state?.head).toBe(v.head_after_record);
    });

    it.each(v.refused_statements.map((r) => [r.name, r.step] as const))('refuse what the vault refuses: %s', (_name, step) => {
        put(replayRecord(), step as Step);
    });

    it('stop a phone at its quota', () => {
        let record = replayRecord();
        for (const step of v.quota_after_record as Step[]) record = put(record, step);
        expect(v.max_device_statements).toBe(16);
    });

    it('write the same approval text', () => {
        const b = v.approval_binding;
        expect(
            holderApprovalText({
                members: b.members,
                op: b.op as never,
                handle: b.handle,
                target: b.target === '-' ? undefined : b.target,
                policyVersion: b.policy_version,
                holderId: b.approver,
                holderHead: b.holder_head,
                nonce: b.nonce,
                exp: b.exp,
            }),
        ).toBe(b.text);
    });

    it.each((v.approvals as Approval[]).map((a) => [a.name ?? '', a] as const))('judge approvals as the vault does: %s', (_name, a) => {
        check(replayRecord(), a);
    });

    it('let a recovery-phrase statement branch from the genesis a month later, and win', () => {
        const rec = v.recovery_after_record;
        const after = put(replayRecord(), rec.step as Step);
        expect(after.head).toBe(rec.head_after);
        check(after, rec.approval_on_the_old_line as Approval);
    });

    it('order two root lines by which was received first, never by their dates', () => {
        const rec = v.recovery_after_record;
        const after = put(put(replayRecord(), rec.step as Step), rec.a_root_line_received_later as Step);
        expect(after.head).toBe(rec.head_after_both);
        expect(rec.head_after_both).toBe(rec.head_after);
    });
});
