// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What a vault approval's card is called and how it explains itself, by
 * operation: one table of translation keys, with a generic title and
 * explanation for any operation it does not name.
 */

import { AV_GENESIS_OP } from './av-genesis';
import { APP_POLICY_OP, APP_RECOVERY_OP, MEMBER_DESTROYED_OP } from './vault-approval-check';

export interface VaultApprovalCopy {
    /** The card's title. */
    title: string;
    /** The plain-language explanation under the subject. */
    explain: string;
    /** The explanation when the request names its app, where it differs. */
    explainNamedApp?: string;
}

const COPY: Record<string, VaultApprovalCopy> = {
    promote: {
        title: 'vaultApprovals.approveNewVersion',
        explain: 'vaultApprovals.explainPromoteEnclave',
        explainNamedApp: 'vaultApprovals.explainPromoteApp',
    },
    export: { title: 'vaultApprovals.approveKeyExport', explain: 'vaultApprovals.explainExport' },
    [APP_POLICY_OP]: { title: 'vaultApprovals.approvePolicy', explain: 'vaultApprovals.explainPolicy' },
    [APP_RECOVERY_OP]: { title: 'vaultApprovals.approveAppRecovery', explain: 'vaultApprovals.explainAppRecovery' },
    [MEMBER_DESTROYED_OP]: { title: 'vaultApprovals.approveMemberDestroyed', explain: 'vaultApprovals.explainMemberDestroyed' },
    reshare: { title: 'vaultApprovals.approveReshare', explain: 'vaultApprovals.explainReshare' },
    update_policy_from: { title: 'vaultApprovals.approveKeyRules', explain: 'vaultApprovals.explainKeyRules' },
    create: { title: 'vaultApprovals.approveKeyCreate', explain: 'vaultApprovals.explainKeyCreate' },
    delete: { title: 'vaultApprovals.approveKeyDelete', explain: 'vaultApprovals.explainKeyDelete' },
    delete_after: { title: 'vaultApprovals.approveOldKeyDelete', explain: 'vaultApprovals.explainOldKeyDelete' },
    // Its own text only: never another operation's.
    [AV_GENESIS_OP]: { title: 'vaultApprovals.approveAvGenesis', explain: 'vaultApprovals.explainAvGenesis' },
    retire_tee: { title: 'vaultApprovals.approveRetireTee', explain: 'vaultApprovals.explainRetireTee' },
};

const GENERIC: VaultApprovalCopy = { title: 'vaultApprovals.approveOperation', explain: 'vaultApprovals.explainOther' };

/** The translation keys for a request's title and explanation. */
export function vaultApprovalCopy(summary: { operation: string; app_name?: string }): { title: string; explain: string } {
    const copy = Object.hasOwn(COPY, summary.operation) ? COPY[summary.operation] : GENERIC;
    return {
        title: copy.title,
        explain: summary.app_name && copy.explainNamedApp ? copy.explainNamedApp : copy.explain,
    };
}
