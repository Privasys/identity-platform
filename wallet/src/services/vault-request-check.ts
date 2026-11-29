// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One vault approval, checked before Approve is offered.
 *
 * A vault operation is approvable only once what the card shows is what the
 * passkey would sign (binding v2, services/vault-approval-v2) and its vaults
 * run a published Enclave Vault release (releaseVerdict). A key renewal
 * (reshare) is also recomputed from its resharing context
 * (services/vault-reshare). An app's policy or recovery keeps its own binding
 * and is recomputed from what the card shows (checkAppApproval); a request
 * without its binding is refused. A holder's approval passes the same checks,
 * and is refused unless it names this phone's holder at a head on its winning
 * line, with this phone enrolled (services/holder-store).
 */

import { holderApprovalStands } from './holder-store';
import type { BillingPlatform } from './platforms';
import type { VaultApprovalRequest } from './vault-approval-api';
import { checkAppApproval, checkV2, isAppApproval, releaseVerdict, type ReleaseVerdict } from './vault-approval-v2';
import { checkReshare, type VaultRelease } from './vault-reshare';

/** What the check says of a vault approval. */
export type VaultCheck =
    | { kind: 'checking' }
    | {
          kind: 'ok';
          release: VaultRelease;
          /** v2: which platform the vaults are on. */
          platform?: BillingPlatform;
          /** A key renewal: the new vaults and how many of them must agree. */
          quorum?: { vaults: number; threshold: number };
          successor?: string;
          /** The rules the approval installs, and the ones in force when it binds them too. */
          newPolicy?: unknown;
          currentPolicy?: unknown;
      }
    | Exclude<ReleaseVerdict, { kind: 'ok' }>;

/**
 * Check a vault operation's approval: its binding against the challenge, then
 * its vaults' release. Not for an app's own approval (needsVaultCheck).
 */
export async function checkVaultRequest(
    req: Pick<VaultApprovalRequest, 'vault_op' | 'summary'>,
    nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<VaultCheck> {
    const s = req.summary;
    if (s.operation === 'reshare') {
        const reshare = checkReshare(s);
        const bound = reshare ? checkV2(req.vault_op, s, nowSeconds) : null;
        if (!reshare || !bound || !(await holderIsMine(bound.holder))) return { kind: 'mismatch' };
        const verdict = await releaseVerdict([reshare.mrenclave], ['reshare']);
        if (verdict.kind !== 'ok') return verdict;
        return { kind: 'ok', release: verdict.release, quorum: { vaults: reshare.vaults.length, threshold: reshare.threshold } };
    }
    const checked = checkV2(req.vault_op, s, nowSeconds);
    if (!checked || !(await holderIsMine(checked.holder))) return { kind: 'mismatch' };
    const verdict = await releaseVerdict(checked.builds, [checked.op], {
        hint: typeof s.vault_release === 'string' ? s.vault_release : undefined,
        billingIds: checked.billingIds,
    });
    if (verdict.kind !== 'ok') return verdict;
    return {
        kind: 'ok',
        release: verdict.release,
        platform: verdict.platform,
        successor: checked.successor,
        newPolicy: checked.newPolicy,
        currentPolicy: checked.currentPolicy,
    };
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
    return check.kind === 'ok' || check.kind === 'mismatch';
}

/** Whether a card may offer Approve: its check passed, or it has none to pass. */
export function checkAllowsApproval(check: VaultCheck | undefined): boolean {
    return !check || check.kind === 'ok';
}
