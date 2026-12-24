// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A vault approval, checked before it is shown. Every vault operation is on
 * the approval binding. An app's own approvals, its policy and a recovery it defines,
 * which the app checks rather than a vault, are on the same text with no
 * vaults named (app_policy and app_recovery, wire formats §16; checkAppApproval).
 *
 * The request arrives through privasys.id with the fields of the binding, the
 * identities of the vaults it names and, for a policy change, the policies.
 * `checkVaultApproval` runs the check every bound approval gets (services/vault-bound-check)
 * and refuses one that has expired. `releaseVerdict` then names the vaults'
 * build as a published Enclave Vault release, from GitHub.
 */

import { APPROVAL_MAX_SECONDS, CLOCK_MARGIN_SECONDS, verifyBoundEntry, type BoundApproval } from './vault-bound-check';
import {
    APP_POLICY_OP,
    APP_RECOVERY_OP,
    APP_POLICY_HANDLE,
    APP_RECOVERY_HANDLE,
    checkAppPolicy,
    checkAppRecovery,
    checkMemberDestroyed,
    MEMBER_DESTROYED_OP,
    type AppRecoveryFields,
} from './app-approval';

export {
    APP_POLICY_OP,
    APP_RECOVERY_OP,
    appRecoveryTarget,
    checkAppPolicy,
    checkAppRecovery,
    checkMemberDestroyed,
    MEMBER_DESTROYED_OP,
    type AppRecoveryFields,
    type CheckedAppPolicy,
    type CheckedMemberStatement,
    type CheckedAppRecovery,
} from './app-approval';
import { AV_GENESIS_OP, checkAvGenesis, type AvGenesis, type AvPlatform } from './av-genesis';
import type { VaultApprovalSummary } from './vault-approval-api';
import { billingPlatform, type BillingPlatform } from './platforms';
import { verifyDevGroup } from './vault-dev-check';
import type { VaultIdentity } from './vault-identity';
import { devVaultReleaseFor, vaultReleaseFor, type VaultRelease } from './vault-reshare';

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

/** The fields of a request's summary an approval is checked on. */
export type ApprovalCheckSummary = Pick<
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
    | 'genesis'
>;

/** A checked approval; for the attribute verifier's genesis, the genesis it binds. */
export type CheckedVaultApproval = BoundApproval & { avGenesis?: { genesis: AvGenesis; platform: AvPlatform } };

/** Whether an operation is an app's policy: approved for the app's enclave, which checks it, not a vault. */
export const isAppPolicy = (operation: string): boolean => operation === APP_POLICY_OP;

/** Whether an approval is one an app checks itself, not a vault: its policy,
 *  or a recovery it defines (a Drive's tenant recovery). */
export const isAppApproval = (operation: string): boolean =>
    operation === APP_POLICY_OP || operation === APP_RECOVERY_OP || operation === MEMBER_DESTROYED_OP;

/**
 * An app's approval, recomputed: the challenge must be the binding of what the
 * card shows, with its document or what the recovery grants, and not yet
 * expired. Anything else is refused.
 */
export function checkAppApproval(
    vaultOp: string,
    summary: {
        operation: string;
        handle: string;
        measurement: string;
        policy_version?: number;
        binding?: BindingFields;
        document?: string;
        recovery?: AppRecoveryFields;
    },
    nowSec: number = Math.floor(Date.now() / 1000),
): boolean {
    if (summary.operation === APP_POLICY_OP) return checkAppPolicy(vaultOp, summary, nowSec) !== null;
    if (summary.operation === APP_RECOVERY_OP) return checkAppRecovery(vaultOp, summary, nowSec) !== null;
    if (summary.operation === MEMBER_DESTROYED_OP) return checkMemberDestroyed(vaultOp, summary, nowSec) !== null;
    return false;
}

/**
 * Check a single approval against the challenge it would sign. Null when
 * anything is missing or disagrees: the card then offers only Decline. A
 * holder's approval passes this check too, with the holder it names; the
 * caller checks that holder is this phone's (services/holder-store).
 */
export function checkVaultApproval(vaultOp: string, summary: ApprovalCheckSummary, nowSeconds: number): CheckedVaultApproval | null {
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
    // The attribute verifier's genesis: bound by its target to the genesis
    // relayed beside it, which must agree with the binding throughout.
    if (checked.op === AV_GENESIS_OP) {
        if (!summary.binding) return null;
        const av = checkAvGenesis(checked, summary.binding, summary.genesis);
        return av ? { ...checked, avGenesis: av } : null;
    }
    if (summary.genesis !== undefined && summary.genesis !== null) return null;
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
    /** Never given here; the checks that call this give it for what they bind. */
    | { kind: 'mismatch' };

/**
 * The one release verdict, for a single approval, a key renewal and a batch:
 * the vaults' build named as a published Enclave Vault release and, given
 * their billing ids, the platform they are on.
 * `hint` is a release tag relayed with the request: it says where to look
 * first, and GitHub's answer is what counts.
 */
export async function releaseVerdict(
    builds: readonly string[],
    opts: {
        hint?: string;
        billingIds?: readonly string[];
        /**
         * The vaults the approval binds and the identities relayed for them.
         * Given, a build that is no production release may still be a
         * release's dev build: named only when every one of these vaults is
         * confirmed by the attestation servers as a published dev build with
         * the test platform's billing id (services/vault-dev-check). Never
         * for a production group, whose dev build is refused as before.
         */
        members?: readonly string[];
        identities?: readonly VaultIdentity[];
    } = {},
): Promise<ReleaseVerdict> {
    if (builds.length !== 1) return { kind: 'unpublished', build: builds.join(', ') };
    let release: VaultRelease | null;
    try {
        release = await vaultReleaseFor(builds[0], opts.hint);
    } catch (e) {
        // Which lookup could not be made, never what it was about: the card says only "could not check".
        console.warn(`[vault-release] could not check: the release list (${e instanceof Error ? e.message : 'error'})`);
        return { kind: 'unreachable' };
    }
    if (!release && opts.members && opts.members.length > 0 && opts.identities) {
        let dev: VaultRelease | null;
        try {
            dev = await devVaultReleaseFor(builds[0], opts.hint);
        } catch (e) {
            console.warn(`[vault-release] could not check: the dev release list (${e instanceof Error ? e.message : 'error'})`);
            return { kind: 'unreachable' };
        }
        if (dev) {
            const group = await verifyDevGroup(opts.members, opts.identities);
            if (group.kind === 'unreachable') return { kind: 'unreachable' };
            if (group.kind === 'ok') release = dev;
        }
    }
    if (!release) return { kind: 'unpublished', build: builds[0] };
    if (!opts.billingIds) return { kind: 'ok', release };
    return { kind: 'ok', release, platform: await billingPlatform([...opts.billingIds]) };
}
