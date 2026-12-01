// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The approvals an app checks itself, on the vault approval text with no
 * vaults named (wire formats §16): an app's policy and a Drive tenant
 * recovery. Each is rebuilt from the fields the card shows, and what it binds
 * (the document, the grant) must come with it, so the holder approves only
 * what they can read. Depends on the binding text only, so the single card and
 * the batch check share it.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import { bytesToHex } from '@/utils/encoding';

import type { VaultApprovalSummary } from './vault-approval-api';
import { APPROVAL_MAX_SECONDS, CLOCK_MARGIN_SECONDS } from './vault-bound-check';
import { appBindingVaultOp } from './vault-binding';

/** An app's policy on the current text, with no vaults named (wire formats §16). */
export const APP_POLICY_V2 = 'app_policy';

export const APP_POLICY_HANDLE = /^app:([A-Za-z0-9_-]{1,64}):policy$/;
export const OIDC_APPROVER = /^oidc:\d+:\S+$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** A Drive tenant recovery on the current text (wire formats §16.1). */
export const APP_RECOVERY_V2 = 'app_recovery';

export const APP_RECOVERY_HANDLE = /^app:([A-Za-z0-9_-]{1,64}):recover:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

/** What a Drive tenant recovery grants, as privasys.id relays it. */
export interface AppRecoveryFields {
    recovery_id: string;
    tenant_id: string;
    grantee_sub: string;
    ttl_seconds: number;
    reason: string;
}

/**
 * A recovery's target: hex SHA-256 of "privasys-drive-recovery/v2\n" recovery
 * id "\n" tenant id "\n" grantee sub "\nread\n" ttl seconds "\n" reason. Null
 * when a field cannot be one line.
 */
export function appRecoveryTarget(r: AppRecoveryFields): string | null {
    const lines = [r.recovery_id, r.tenant_id, r.grantee_sub, r.reason];
    if (lines.some((v) => typeof v !== 'string' || v === '' || /[\n\r]/.test(v))) return null;
    if (!Number.isSafeInteger(r.ttl_seconds) || r.ttl_seconds <= 0) return null;
    const text = `privasys-drive-recovery/v2\n${r.recovery_id}\n${r.tenant_id}\n${r.grantee_sub}\nread\n${r.ttl_seconds}\n${r.reason}`;
    return bytesToHex(sha256(new TextEncoder().encode(text)));
}

/** A recovery on the current text, as checked: its app, its id, and what it grants when that came with it. */
export interface CheckedAppRecovery {
    appId: string;
    recoveryId: string;
    /** What the recovery grants, its digest the target. */
    recovery: AppRecoveryFields;
}

/**
 * A Drive tenant recovery on the current text (app_recovery), rebuilt from the
 * fields the card shows, as an app policy is: no vaults, a recovery's handle,
 * no policy version, an approver privasys.id signs for, and not expired. What
 * it grants must come with it and hash to the target. Null when anything
 * disagrees, or what it grants is missing.
 */
export function checkAppRecoveryV2(
    vaultOp: string,
    summary: Pick<VaultApprovalSummary, 'operation' | 'handle' | 'binding' | 'recovery'>,
    nowSec: number = Math.floor(Date.now() / 1000),
): CheckedAppRecovery | null {
    const b = summary.binding;
    if (summary.operation !== APP_RECOVERY_V2 || !b || b.op !== APP_RECOVERY_V2) return null;
    if (!Array.isArray(b.members) || b.members.length !== 0 || b.handle !== summary.handle || b.policy_version !== 0) return null;
    const m = APP_RECOVERY_HANDLE.exec(b.handle);
    if (!m || !HEX64.test(b.target)) return null;
    if (!OIDC_APPROVER.test(b.approver) || b.holder_head !== '-') return null;
    if (!Number.isSafeInteger(b.exp) || b.exp <= nowSec || b.exp > nowSec + APPROVAL_MAX_SECONDS + CLOCK_MARGIN_SECONDS) return null;
    let op: string;
    try {
        op = appBindingVaultOp({
            op: APP_RECOVERY_V2,
            handle: b.handle,
            target: b.target,
            policyVersion: 0,
            approver: b.approver,
            nonce: b.nonce,
            exp: b.exp,
        });
    } catch {
        return null;
    }
    if (op !== vaultOp) return null;
    // What it grants is required: the holder approves what they can read,
    // never a digest alone (Security, 2026-12-01).
    const r = summary.recovery;
    if (!r || r.recovery_id !== m[2] || appRecoveryTarget(r) !== b.target) return null;
    return { appId: m[1] as string, recoveryId: m[2] as string, recovery: r };
}

/** An app policy on the current text, as checked: its app, its seq, and its document when it came with it. */
export interface CheckedAppPolicy {
    appId: string;
    seq: number;
    /** The document exactly as signed, its bytes hashing to the target. */
    document: string;
}

/**
 * An app policy on the current text (app_policy), rebuilt from the fields the
 * card shows: no vaults, an app policy's handle, the document's digest as the
 * target, an approver privasys.id signs for, and not expired. The document
 * must come with it, hash to the target exactly as sent, and be that app's at
 * that seq. Null when anything disagrees, or the document is missing.
 */
export function checkAppPolicyV2(
    vaultOp: string,
    summary: Pick<VaultApprovalSummary, 'operation' | 'handle' | 'binding' | 'document'>,
    nowSec: number = Math.floor(Date.now() / 1000),
): CheckedAppPolicy | null {
    const b = summary.binding;
    if (summary.operation !== APP_POLICY_V2 || !b || b.op !== APP_POLICY_V2) return null;
    if (!Array.isArray(b.members) || b.members.length !== 0 || b.handle !== summary.handle) return null;
    const app = APP_POLICY_HANDLE.exec(b.handle);
    if (!app || !HEX64.test(b.target)) return null;
    // An issuer's approval; a holder's of an app policy comes later.
    if (!OIDC_APPROVER.test(b.approver) || b.holder_head !== '-') return null;
    if (!Number.isSafeInteger(b.exp) || b.exp <= nowSec || b.exp > nowSec + APPROVAL_MAX_SECONDS + CLOCK_MARGIN_SECONDS) return null;
    let op: string;
    try {
        op = appBindingVaultOp({
            op: APP_POLICY_V2,
            handle: b.handle,
            target: b.target,
            policyVersion: b.policy_version,
            approver: b.approver,
            nonce: b.nonce,
            exp: b.exp,
        });
    } catch {
        return null;
    }
    if (op !== vaultOp) return null;
    // The document is required: the holder approves what they can read,
    // never a digest alone (Security, 2026-12-01).
    const doc = summary.document;
    if (typeof doc !== 'string' || bytesToHex(sha256(new TextEncoder().encode(doc))) !== b.target) return null;
    let head: { app_id?: unknown; seq?: unknown };
    try {
        head = JSON.parse(doc);
    } catch {
        return null;
    }
    if (head.app_id !== app[1] || head.seq !== b.policy_version) return null;
    return { appId: app[1] as string, seq: b.policy_version, document: doc };
}

