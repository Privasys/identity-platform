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

import { sha256 } from '@/services/crypto';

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

/**
 * A key owner's statement that a member of a vault group was destroyed with
 * its host, or its withdrawal (op member_destroyed). The runtime and the CLI
 * check it, never a vault, so its text names no vault. Everything the card
 * shows comes from the statement's own bytes, which the approval binds.
 */
export const MEMBER_DESTROYED_V2 = 'member_destroyed';

export const MEMBER_DESTROYED_HANDLE =
    /^group:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):member:([0-9a-f]{64}|unknown)$/;

const DESTROYED_TYPE = 'privasys-member-destroyed';
const WITHDRAWN_TYPE = 'privasys-member-destroyed-withdrawn';
const STATEMENT_FIELDS = [
    'endpoint',
    'evidence',
    'group_id',
    'group_name',
    'member_id',
    'member_name',
    'remaining',
    'stated_at',
    'type',
    'v',
];
/** How far stated_at may be from now, as the runtime allows from the token's iat. */
const STATED_AT_WINDOW_SECONDS = 600;

/** A destroyed member's statement, as checked. */
export interface CheckedMemberStatement {
    withdrawn: boolean;
    groupId: string;
    groupName: string;
    /** The member's id, or null where it was never recorded (the address alone names it). */
    memberId: string | null;
    memberName: string;
    endpoint: string;
    evidence: string;
    /** The members the keys then move with: none when this was the group's last member. */
    remaining: { name: string; endpoint: string }[];
    statedAt: number;
}

// Control and bidirectional-format characters; a newline only where allowed.
const CONTROL = /[\u0000-\u001f\u007f-\u009f­؜᠎​-‏‪-‮⁠-⁤⁦-⁯﻿￹-￻]/u;
const oneLine = (v: unknown): v is string => typeof v === 'string' && v !== '' && v.length <= 128 && !CONTROL.test(v);

function endpointKey(v: unknown): string | null {
    if (typeof v !== 'string' || CONTROL.test(v) || /[\s/]/.test(v)) return null;
    const m = /^(\[[0-9A-Fa-f:.]+\]|[^:[\]]+):([1-9][0-9]{0,4})$/.exec(v);
    if (!m || Number(m[2]) > 65535) return null;
    return v.toLowerCase();
}

/** Parse a statement exactly as privasys.id and the runtime accept it, or null. */
export function parseMemberStatement(doc: string, groupId: string, memberId: string, nowSec: number): CheckedMemberStatement | null {
    if (doc === '' || doc.length > 16384) return null;
    let s: Record<string, unknown>;
    try {
        s = JSON.parse(doc);
    } catch {
        return null;
    }
    if (!s || typeof s !== 'object' || Array.isArray(s)) return null;
    const keys = Object.keys(s).sort();
    if (keys.length !== STATEMENT_FIELDS.length || keys.some((k, i) => k !== STATEMENT_FIELDS[i])) return null;
    if (s.v !== 1 || (s.type !== DESTROYED_TYPE && s.type !== WITHDRAWN_TYPE)) return null;
    if (s.group_id !== groupId || s.member_id !== memberId) return null;
    if (!oneLine(s.group_name) || !oneLine(s.member_name)) return null;
    const own = endpointKey(s.endpoint);
    if (!own) return null;
    const evidence = s.evidence;
    if (typeof evidence !== 'string' || evidence === '' || evidence.length > 2000 || CONTROL.test(evidence.replace(/\n/g, ' '))) return null;
    // Empty for the last member of a group that is retired entirely.
    if (!Array.isArray(s.remaining) || s.remaining.length > 16) return null;
    const endpoints = new Set([own]);
    const names = new Set([s.member_name]);
    const remaining: { name: string; endpoint: string }[] = [];
    for (const r of s.remaining as unknown[]) {
        if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
        const e = r as Record<string, unknown>;
        if (Object.keys(e).sort().join(',') !== 'endpoint,name') return null;
        const key = endpointKey(e.endpoint);
        if (!oneLine(e.name) || !key || endpoints.has(key) || names.has(e.name)) return null;
        endpoints.add(key);
        names.add(e.name);
        remaining.push({ name: e.name, endpoint: e.endpoint as string });
    }
    const statedAt = s.stated_at;
    if (!Number.isSafeInteger(statedAt) || (statedAt as number) <= 0) return null;
    // privasys.id refuses a statement more than 10 minutes from the begin, and
    // the card may be opened until the approval expires.
    const skew = STATED_AT_WINDOW_SECONDS + APPROVAL_MAX_SECONDS + CLOCK_MARGIN_SECONDS;
    if (Math.abs((statedAt as number) - nowSec) > skew) return null;
    return {
        withdrawn: s.type === WITHDRAWN_TYPE,
        groupId,
        groupName: s.group_name as string,
        memberId: memberId === 'unknown' ? null : memberId,
        memberName: s.member_name as string,
        endpoint: s.endpoint as string,
        evidence,
        remaining,
        statedAt: statedAt as number,
    };
}

/**
 * A destroyed member's statement on the current text (member_destroyed),
 * rebuilt from the fields the card shows: no vaults, a group member's handle,
 * the statement's digest as the target, policy version 1, an approver
 * privasys.id signs for (issuer 0, never a holder), and not expired. The
 * statement must come with it, hash to the target exactly as sent, and be in
 * its exact form. Null when anything disagrees, or the statement is missing.
 */
export function checkMemberDestroyedV2(
    vaultOp: string,
    summary: Pick<VaultApprovalSummary, 'operation' | 'handle' | 'binding' | 'document'>,
    nowSec: number = Math.floor(Date.now() / 1000),
): CheckedMemberStatement | null {
    const b = summary.binding;
    if (summary.operation !== MEMBER_DESTROYED_V2 || !b || b.op !== MEMBER_DESTROYED_V2) return null;
    if (!Array.isArray(b.members) || b.members.length !== 0 || b.handle !== summary.handle || b.policy_version !== 1) return null;
    const m = MEMBER_DESTROYED_HANDLE.exec(b.handle);
    if (!m || !HEX64.test(b.target)) return null;
    if (!/^oidc:0:\S+$/.test(b.approver) || b.holder_head !== '-') return null;
    if (!Number.isSafeInteger(b.exp) || b.exp <= nowSec || b.exp > nowSec + APPROVAL_MAX_SECONDS + CLOCK_MARGIN_SECONDS) return null;
    let op: string;
    try {
        op = appBindingVaultOp({
            op: MEMBER_DESTROYED_V2,
            handle: b.handle,
            target: b.target,
            policyVersion: 1,
            approver: b.approver,
            nonce: b.nonce,
            exp: b.exp,
        });
    } catch {
        return null;
    }
    if (op !== vaultOp) return null;
    const doc = summary.document;
    if (typeof doc !== 'string' || bytesToHex(sha256(new TextEncoder().encode(doc))) !== b.target) return null;
    return parseMemberStatement(doc, m[1] as string, m[2] as string, nowSec);
}

