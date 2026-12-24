// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One vault approval, checked before Approve is offered.
 *
 * A vault operation is approvable only once what the card shows is what the
 * passkey would sign (the approval binding, services/vault-approval-check) and its vaults
 * run a published Enclave Vault release (releaseVerdict). A key renewal
 * (reshare) is also recomputed from its resharing context
 * (services/vault-reshare). An app's policy or recovery, on the same text with
 * no vaults, is recomputed from what the card shows (checkAppApproval); a request
 * without its binding is refused. A holder's approval passes the same checks,
 * and is refused unless it names this phone's holder at a head on its winning
 * line, with this phone enrolled (services/holder-store).
 */

import { avReleaseFor, type AvGenesis, type AvPlatform, type AvRelease } from './av-genesis';
import { holderApprovalStands } from './holder-store';
import type { BillingPlatform } from './platforms';
import type { VaultApprovalRequest } from './vault-approval-api';
import { checkAppApproval, checkVaultApproval, isAppApproval, releaseVerdict, type ReleaseVerdict } from './vault-approval-check';
import { claimsTestPlatform, verifyDevGroup } from './vault-dev-check';
import type { VaultIdentity } from './vault-identity';
import { promoteEgress, type PromoteEgress } from './vault-egress';
import { checkReshare, devVaultReleaseFor, vaultReleaseFor, type VaultRelease } from './vault-reshare';
import { namesAnotherApp } from './vault-approval-batch';

/** What the check says of a vault approval. */
export type VaultCheck =
    | { kind: 'checking' }
    | {
          kind: 'ok';
          release: VaultRelease;
          /** Which platform the vaults are on. */
          platform?: BillingPlatform;
          /** A key renewal: the new vaults and how many of them must agree. */
          quorum?: { vaults: number; threshold: number };
          successor?: string;
          /** The rules the approval installs, and the ones in force when it binds them too. */
          newPolicy?: unknown;
          currentPolicy?: unknown;
          /** A promote: the new version's network line, and whether it drops a live confinement. */
          egress?: PromoteEgress;
          /** The attribute verifier's genesis: what it creates, and its published release. */
          avGenesis?: { genesis: AvGenesis; platform: AvPlatform; release: AvRelease };
      }
    | Exclude<ReleaseVerdict, { kind: 'ok' }>
    /** A key renewal across platforms, or onto a dev build for vaults not shown to be on the test platform. */
    | { kind: 'crossPlatform' };

/**
 * Check a vault operation's approval: its binding against the challenge, then
 * its vaults' release. Not for an app's own approval (needsVaultCheck).
 */
export async function checkVaultRequest(
    req: Pick<VaultApprovalRequest, 'vault_op' | 'summary'>,
    nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<VaultCheck> {
    const s = req.summary;
    if (namesAnotherApp(s)) return { kind: 'mismatch' };
    if (s.operation === 'reshare') {
        const reshare = checkReshare(s);
        const bound = reshare ? checkVaultApproval(req.vault_op, s, nowSeconds) : null;
        if (!reshare || !bound || !(await holderIsMine(bound.holder))) return { kind: 'mismatch' };
        const target = await reshareTarget(reshare.mrenclave, bound.members, bound.billingIds, s.member_identities);
        if (target.kind !== 'ok') return target;
        return { kind: 'ok', release: target.release, quorum: { vaults: reshare.vaults.length, threshold: reshare.threshold } };
    }
    const checked = checkVaultApproval(req.vault_op, s, nowSeconds);
    if (!checked || !(await holderIsMine(checked.holder))) return { kind: 'mismatch' };
    // A promote's network line, bound by the digest the passkey signs: a
    // relayed profile that is not that one refuses the approval.
    let egress: PromoteEgress | undefined;
    if (s.operation === 'promote') {
        try {
            egress = promoteEgress(s.measurement, s.target_profile, s.current_profiles);
        } catch {
            return { kind: 'mismatch' };
        }
    }
    const verdict = await releaseVerdict(checked.builds, {
        hint: typeof s.vault_release === 'string' ? s.vault_release : undefined,
        billingIds: checked.billingIds,
        members: checked.members,
        identities: s.member_identities,
    });
    if (verdict.kind !== 'ok') return verdict;
    let avGenesis: { genesis: AvGenesis; platform: AvPlatform; release: AvRelease } | undefined;
    if (checked.avGenesis) {
        const { genesis, platform } = checked.avGenesis;
        // The verifier and its vaults on one platform: production's on a
        // production release's build, the test platform's on a dev build
        // its vaults were shown to run there.
        const onTest = verdict.release.dev === true;
        if (platform === 'test' ? !onTest : onTest || claimsTestPlatform(checked.billingIds)) return { kind: 'crossPlatform' };
        let release: AvRelease | null;
        try {
            release = await avReleaseFor(genesis.image_digest, platform);
        } catch (e) {
            console.warn(`[vault-release] could not check: ${e instanceof Error ? e.message : 'error'}`);
            return { kind: 'unreachable' };
        }
        if (!release) return { kind: 'unpublished', build: genesis.image_digest };
        avGenesis = { genesis, platform, release };
    }
    return {
        kind: 'ok',
        ...(avGenesis ? { avGenesis } : {}),
        ...(egress ? { egress } : {}),
        release: verdict.release,
        platform: verdict.platform,
        successor: checked.successor,
        newPolicy: checked.newPolicy,
        currentPolicy: checked.currentPolicy,
    };
}

/**
 * The release a key renewal moves the key onto, on the same platform as the
 * vaults it leaves (services/vault-dev-check):
 *
 * - a production build (mrenclave.txt of a full release) for a group whose
 *   unverified billing ids do not say the test platform: as before;
 * - a dev build (mrenclave.dev.txt, a prerelease allowed) only for a group
 *   whose every member's quote the attestation servers confirmed as a
 *   published dev build with the test platform's billing id.
 *
 * Anything else across platforms is refused; a check that could not be made
 * is "could not check", never a refusal or an approval.
 */
async function reshareTarget(
    mrenclave: string,
    members: readonly string[],
    billingIds: readonly string[],
    identities: VaultIdentity[] | undefined,
): Promise<{ kind: 'ok'; release: VaultRelease } | Exclude<VaultCheck, { kind: 'ok' } | { kind: 'checking' }>> {
    let prod: VaultRelease | null = null;
    let prodUnreachable = false;
    try {
        prod = await vaultReleaseFor(mrenclave);
    } catch {
        prodUnreachable = true;
    }
    if (prod) return claimsTestPlatform(billingIds) ? { kind: 'crossPlatform' } : { kind: 'ok', release: prod };
    let dev: VaultRelease | null;
    try {
        dev = await devVaultReleaseFor(mrenclave);
    } catch {
        return { kind: 'unreachable' };
    }
    if (!dev) return prodUnreachable ? { kind: 'unreachable' } : { kind: 'unpublished', build: mrenclave };
    const group = await verifyDevGroup(members, identities);
    if (group.kind === 'unreachable') return { kind: 'unreachable' };
    if (group.kind === 'refused') return { kind: 'crossPlatform' };
    return { kind: 'ok', release: dev };
}

/** An issuer approval names no holder; a holder approval must name this phone's, where this phone may approve. */
async function holderIsMine(holder: { holderId: string; holderHead: string } | undefined): Promise<boolean> {
    return !holder || holderApprovalStands(holder.holderId, holder.holderHead);
}

/** Whether a request is a vault operation, checked by checkVaultRequest, rather than an app's own approval. */
export function needsVaultCheck(req: Pick<VaultApprovalRequest, 'summary'>): boolean {
    return !isAppApproval(req.summary.operation);
}

/**
 * The check a card shows. A vault operation has the result of
 * checkVaultRequest, or is still being checked. An app's own approval is
 * recomputed here: undefined when it holds, a mismatch when it does not.
 */
export function vaultCheckFor(
    req: Pick<VaultApprovalRequest, 'vault_op' | 'summary'>,
    checks: Readonly<Record<string, VaultCheck>>,
): VaultCheck | undefined {
    if (needsVaultCheck(req)) return checks[req.vault_op] ?? { kind: 'checking' };
    return checkAppApproval(req.vault_op, req.summary) ? undefined : { kind: 'mismatch' };
}

/** Whether a check is final: approvable, or refused for what it binds. Any other is checked again on refresh. */
export function isSettledCheck(check: VaultCheck): boolean {
    return check.kind === 'ok' || check.kind === 'mismatch' || check.kind === 'crossPlatform';
}

/** Whether a card may offer Approve: its check passed, or it has none to pass. */
export function checkAllowsApproval(check: VaultCheck | undefined): boolean {
    return !check || check.kind === 'ok';
}
