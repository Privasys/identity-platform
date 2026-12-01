// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A vault approval, checked before it is shown. Every vault operation is on
 * binding v2. An app's policy, which the app checks rather than a vault, is on
 * the same text with no vaults named (app_policy, wire formats §16), or, until
 * its callers move, on its own v1 binding, as an app's recovery still is
 * (checkAppApproval).
 *
 * The request arrives through privasys.id with the fields of the binding, the
 * identities of the vaults it names and, for a policy change, the policies.
 * `checkV2` runs the check every bound approval gets (services/vault-bound-check)
 * and refuses one that has expired. `releaseVerdict` then names the vaults'
 * build as a published Enclave Vault release, from GitHub.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import { bytesToHex } from '@/utils/encoding';

import { APPROVAL_MAX_SECONDS, CLOCK_MARGIN_SECONDS, verifyBoundEntry, type BoundApproval } from './vault-bound-check';
import { appBindingVaultOp } from './vault-binding';
import { computeVaultOp } from './vault-approval-batch';
import type { VaultApprovalSummary } from './vault-approval-api';
import { billingPlatform, type BillingPlatform } from './platforms';
import { vaultReleaseFor, type VaultRelease } from './vault-reshare';

/** The binding's fields, as privasys.id relays them. */
export interface BindingFields {
    members: string[];
    op: string;
    handle: string;
    target: string;
    policy_version: number;
    approver: string;
    holder_head: string;
    nonce: string;
    exp: number;
}

/** The fields of a request's summary a v2 approval is checked on. */
export type V2Summary = Pick<
    VaultApprovalSummary,
    | 'operation'
    | 'handle'
    | 'measurement'
    | 'policy_version'
    | 'binding'
    | 'member_identities'
    | 'new_policy'
    | 'current_policy'
    | 'successor_handle'
    | 'vault_release'
>;

/** An app's policy: approved for the app's enclave, which checks it, not a vault. */
export const APP_POLICY = 'app-policy';
/** An app's policy on the current text, with no vaults named (wire formats §16). */
export const APP_POLICY_V2 = 'app_policy';

/** Whether an operation is an app's policy, in either form. */
export const isAppPolicy = (operation: string): boolean => operation === APP_POLICY || operation === APP_POLICY_V2;

const APP_POLICY_HANDLE = /^app:([A-Za-z0-9_-]{1,64}):policy$/;
const HEX64 = /^[0-9a-f]{64}$/;
const OIDC_APPROVER = /^oidc:\d+:\S+$/;

/** The approvals an app checks itself, not a vault, and the handle each must
 *  name: an app's policy (v1, and on the current text), or a recovery the app
 *  defines (a Drive's tenant recovery, app:<app id>:recover:<id>). */
const APP_APPROVALS: Record<string, (handle: string) => boolean> = {
    [APP_POLICY]: (h) => h.startsWith('app:') && h.endsWith(':policy'),
    [APP_POLICY_V2]: (h) => APP_POLICY_HANDLE.test(h),
    app_recovery: (h) => APP_RECOVERY_HANDLE.test(h),
    'app-recovery': (h) => /^app:[^:\s]+:recover:\S+$/.test(h),
};

/** A Drive tenant recovery on the current text (wire formats §16.1). */
export const APP_RECOVERY_V2 = 'app_recovery';

const APP_RECOVERY_HANDLE = /^app:([A-Za-z0-9_-]{1,64}):recover:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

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
    /** What the recovery grants, its digest the target; absent when the caller sent none. */
    recovery?: AppRecoveryFields;
}

/**
 * A Drive tenant recovery on the current text (app_recovery), rebuilt from the
 * fields the card shows, as an app policy is: no vaults, a recovery's handle,
 * no policy version, an approver privasys.id signs for, and not expired. What
 * it grants, when it came with it, must hash to the target. Null when anything
 * disagrees.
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
    const out: CheckedAppRecovery = { appId: m[1] as string, recoveryId: m[2] as string };
    if (summary.recovery !== undefined) {
        const r = summary.recovery;
        if (!r || r.recovery_id !== out.recoveryId || appRecoveryTarget(r) !== b.target) return null;
        out.recovery = r;
    }
    return out;
}

/** An app policy on the current text, as checked: its app, its seq, and its document when it came with it. */
export interface CheckedAppPolicy {
    appId: string;
    seq: number;
    /** The document exactly as signed, its bytes hashing to the target; absent when the caller sent none. */
    document?: string;
}

/**
 * An app policy on the current text (app_policy), rebuilt from the fields the
 * card shows: no vaults, an app policy's handle, the document's digest as the
 * target, an approver privasys.id signs for, and not expired. A document that
 * came with it must hash to the target, exactly as sent, and be that app's at
 * that seq. Null when anything disagrees.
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
    const out: CheckedAppPolicy = { appId: app[1] as string, seq: b.policy_version };
    if (summary.document !== undefined) {
        const doc = summary.document;
        if (typeof doc !== 'string' || bytesToHex(sha256(new TextEncoder().encode(doc))) !== b.target) return null;
        let head: { app_id?: unknown; seq?: unknown };
        try {
            head = JSON.parse(doc);
        } catch {
            return null;
        }
        if (head.app_id !== out.appId || head.seq !== out.seq) return null;
        out.document = doc;
    }
    return out;
}

/** Whether an approval is one an app checks itself, under its own binding. */
export const isAppApproval = (operation: string): boolean => Object.hasOwn(APP_APPROVALS, operation);

/**
 * An app's approval, recomputed: the challenge must be the binding of what the
 * card shows, for a handle of that kind, with the nonce and expiry privasys.id
 * says it binds, and not yet expired. Anything else is refused.
 */
export function checkAppApproval(
    vaultOp: string,
    summary: {
        operation: string;
        handle: string;
        measurement: string;
        policy_version?: number;
        nonce?: string;
        exp?: number;
        binding?: BindingFields;
        document?: string;
        recovery?: AppRecoveryFields;
    },
    nowSec: number = Math.floor(Date.now() / 1000),
): boolean {
    if (summary.operation === APP_POLICY_V2) return checkAppPolicyV2(vaultOp, summary, nowSec) !== null;
    if (summary.operation === APP_RECOVERY_V2) return checkAppRecoveryV2(vaultOp, summary, nowSec) !== null;
    const handleFits = Object.hasOwn(APP_APPROVALS, summary.operation) ? APP_APPROVALS[summary.operation] : undefined;
    if (!handleFits || !handleFits(summary.handle)) return false;
    if (typeof summary.nonce !== 'string' || !Number.isSafeInteger(summary.exp)) return false;
    if ((summary.exp as number) <= nowSec) return false;
    return computeVaultOp(summary.handle, summary.measurement ?? '', summary.policy_version ?? 0, summary.nonce, summary.exp as number) === vaultOp;
}

/**
 * Check a single v2 approval against the challenge it would sign. Null when
 * anything is missing or disagrees: the card then offers only Decline. A
 * holder's approval passes this check too, with the holder it names; the
 * caller checks that holder is this phone's (services/holder-store).
 */
export function checkV2(vaultOp: string, summary: V2Summary, nowSeconds: number): BoundApproval | null {
    const checked = verifyBoundEntry(vaultOp, {
        operation: summary.operation,
        handle: summary.handle,
        measurement: summary.measurement,
        policyVersion: summary.policy_version ?? 0,
        binding: summary.binding,
        memberIdentities: summary.member_identities,
        newPolicy: summary.new_policy,
        currentPolicy: summary.current_policy,
        successorHandle: summary.successor_handle,
    }, { holder: true });
    if ('refused' in checked) return null;
    if (checked.exp <= nowSeconds) return null;
    if (checked.op === 'delete_after') {
        // Alone, the delete of an old key names the created key that replaces
        // it. That key exists already, so the approval waits for nothing and
        // lives no longer than any other.
        if (!checked.successor) return null;
        if (checked.exp > nowSeconds + APPROVAL_MAX_SECONDS + CLOCK_MARGIN_SECONDS) return null;
    }
    return checked;
}

/** What the wallet says of the vaults an approval is for, before Approve is offered. */
export type ReleaseVerdict =
    /** Every vault runs this published release, on this platform when asked. */
    | { kind: 'ok'; release: VaultRelease; platform?: BillingPlatform }
    /** The vaults do not all claim one build, or it is no published release. */
    | { kind: 'unpublished'; build: string }
    /** GitHub could not be reached. */
    | { kind: 'unreachable' }
    /** A rule change that leaves out the rules it replaces, on vaults that can bind them. */
    | { kind: 'mismatch' };

/**
 * Whether a release binds a rule change to the rules it replaces
 * (`update_policy_from`): v0.42.0 and every release after it. The version is
 * that of a release the vaults' own quotes were matched to, so it is not a
 * claim of whoever relays the request.
 *
 * vault-v0.42.0 is the first release that carries it: it builds enclave-os-mini
 * 0b67549, which contains 1508ec0 (update_policy_from); vault-v0.41.0 builds
 * 463f005, which does not.
 */
export function bindsReplacedRules(version: string): boolean {
    const m = /^v(\d+)\.(\d+)\.(\d+)$/.exec(version);
    if (!m) return false;
    const [major, minor] = [Number(m[1]), Number(m[2])];
    return major > 0 || minor >= 42;
}

/**
 * Whether an operation is refused on vaults running `version`: a rule change
 * that leaves out the rules it replaces, where the vaults can bind them, since
 * the card could not show what changes. The one rule for a single approval
 * and for every entry of a batch.
 */
export function refusedOnRelease(op: string, version: string): boolean {
    return op === 'update_policy' && bindsReplacedRules(version);
}

/**
 * The one release verdict, for a single approval, a key renewal and a batch:
 * the vaults' build named as a published Enclave Vault release, none of `ops`
 * refused on it, and, given their billing ids, the platform they are on.
 * `hint` is a release tag relayed with the request: it says where to look
 * first, and GitHub's answer is what counts.
 */
export async function releaseVerdict(
    builds: readonly string[],
    ops: readonly string[],
    opts: { hint?: string; billingIds?: readonly string[] } = {},
): Promise<ReleaseVerdict> {
    if (builds.length !== 1) return { kind: 'unpublished', build: builds.join(', ') };
    let release: VaultRelease | null;
    try {
        release = await vaultReleaseFor(builds[0], opts.hint);
    } catch {
        return { kind: 'unreachable' };
    }
    if (!release) return { kind: 'unpublished', build: builds[0] };
    // On vaults that can bind the rules being replaced, a rule change that
    // leaves them out is not signed: the card could not show what changes.
    const version = release.version;
    if (ops.some((op) => refusedOnRelease(op, version))) return { kind: 'mismatch' };
    if (!opts.billingIds) return { kind: 'ok', release };
    return { kind: 'ok', release, platform: await billingPlatform([...opts.billingIds]) };
}
