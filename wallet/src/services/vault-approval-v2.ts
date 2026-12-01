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

import { APPROVAL_MAX_SECONDS, CLOCK_MARGIN_SECONDS, verifyBoundEntry, type BoundApproval } from './vault-bound-check';
import {
    APP_POLICY_V2,
    APP_RECOVERY_V2,
    APP_POLICY_HANDLE,
    APP_RECOVERY_HANDLE,
    checkAppPolicyV2,
    checkAppRecoveryV2,
    type AppRecoveryFields,
} from './app-approval';

export {
    APP_POLICY_V2,
    APP_RECOVERY_V2,
    appRecoveryTarget,
    checkAppPolicyV2,
    checkAppRecoveryV2,
    type AppRecoveryFields,
    type CheckedAppPolicy,
    type CheckedAppRecovery,
} from './app-approval';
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

/** Whether an operation is an app's policy, in either form. */
export const isAppPolicy = (operation: string): boolean => operation === APP_POLICY || operation === APP_POLICY_V2;


/** The approvals an app checks itself, not a vault, and the handle each must
 *  name: an app's policy (v1, and on the current text), or a recovery the app
 *  defines (a Drive's tenant recovery, app:<app id>:recover:<id>). */
const APP_APPROVALS: Record<string, (handle: string) => boolean> = {
    [APP_POLICY]: (h) => h.startsWith('app:') && h.endsWith(':policy'),
    [APP_POLICY_V2]: (h) => APP_POLICY_HANDLE.test(h),
    app_recovery: (h) => APP_RECOVERY_HANDLE.test(h),
    'app-recovery': (h) => /^app:[^:\s]+:recover:\S+$/.test(h),
};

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
