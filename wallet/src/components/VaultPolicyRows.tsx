// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A key's rules on a vault approval's card. The rules were tied to what the
 * approval signs (services/vault-request-check) before any of this is shown.
 */

import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { ScrollView, View as RNView } from 'react-native';

import { Text, usePalette } from '@/components/Themed';
import { vaultApprovalStyles, type VaultApprovalStyles } from '@/components/vault-approval-styles';
import { PERSON_OPS, policyDiff, policyFacts, type Gate, type PersonOp } from '@/services/vault-policy-view';

const OP_LABEL: Record<PersonOp, string> = {
    PromoteProfile: 'vaultApprovals.policyOpPromote',
    UpdatePolicy: 'vaultApprovals.policyOpUpdate',
    DeleteKey: 'vaultApprovals.policyOpDelete',
    ExportKey: 'vaultApprovals.policyOpExport',
};

function gateText(gate: Gate, t: TFunction): string {
    return t(
        gate === 'approval'
            ? 'vaultApprovals.policyGateApproval'
            : gate === 'open'
              ? 'vaultApprovals.policyGateOpen'
              : 'vaultApprovals.policyGateNone',
    );
}

/**
 * The rules an approval installs. What changes comes first, when the approval
 * binds the rules in force too; then what the new rules say, in plain facts;
 * then, for a change of a key's rules or a key's creation, the rules in full.
 */
export function VaultPolicyRows({
    newPolicy,
    currentPolicy,
    showFullRules,
}: {
    newPolicy: unknown;
    currentPolicy?: unknown;
    showFullRules: boolean;
}) {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => vaultApprovalStyles(p), [p]);
    return (
        <>
            {currentPolicy !== undefined ? (
                <PolicyChangeRows current={currentPolicy} next={newPolicy} t={t} styles={styles} />
            ) : null}
            <PolicyFactRows policy={newPolicy} t={t} styles={styles} />
            {showFullRules ? (
                <RNView style={styles.summaryBox}>
                    <Text style={styles.summaryLabel}>{t('vaultApprovals.fullRules')}</Text>
                    <ScrollView style={styles.rulesScroll} nestedScrollEnabled>
                        <Text style={styles.rulesText} selectable>
                            {JSON.stringify(newPolicy, null, 2)}
                        </Text>
                    </ScrollView>
                </RNView>
            ) : null}
        </>
    );
}

/**
 * A key's rules as facts: who owns it, who else may approve, which builds
 * can use it, and what needs the owner's approval.
 */
function PolicyFactRows({ policy, t, styles }: { policy: unknown; t: TFunction; styles: VaultApprovalStyles }) {
    let facts;
    try {
        facts = policyFacts(policy);
    } catch {
        return null;
    }
    const row = (key: string, label: string, value: string) => (
        <RNView key={key} style={styles.row}>
            <Text style={styles.label}>{label}</Text>
            <Text style={styles.value}>{value}</Text>
        </RNView>
    );
    return (
        <RNView testID="vault-policy-facts">
            {facts.owner ? row('owner', t('vaultApprovals.policyOwner'), facts.owner) : null}
            {facts.approvers.length > 0 ? row('approvers', t('vaultApprovals.policyApprovers'), facts.approvers.join(', ')) : null}
            {row('builds', t('vaultApprovals.policyBuilds'), facts.builds.length > 0 ? facts.builds.join(', ') : t('common.none'))}
            {PERSON_OPS.map((op) => row(op, t(OP_LABEL[op]), gateText(facts.gates[op], t)))}
            {row('updates', t('vaultApprovals.policyFollowsUpdates'), t(facts.followsUpdates ? 'common.yes' : 'common.no'))}
        </RNView>
    );
}

/**
 * What changes between the rules in force and the new ones, fact by fact.
 * Shown only when the approval binds both, so the change is what is signed.
 */
function PolicyChangeRows({ current, next, t, styles }: { current: unknown; next: unknown; t: TFunction; styles: VaultApprovalStyles }) {
    let diff;
    try {
        diff = policyDiff(current, next);
    } catch {
        return null;
    }
    const none = t('common.none');
    const row = (key: string, label: string, value: string) => (
        <RNView key={key} style={styles.row}>
            <Text style={styles.label}>{label}</Text>
            <Text style={styles.value}>{value}</Text>
        </RNView>
    );
    const yesNo = (v: boolean) => t(v ? 'common.yes' : 'common.no');
    return (
        <RNView style={styles.summaryBox} testID="vault-policy-changes">
            <Text style={styles.summaryLabel}>{t('vaultApprovals.batchWhatChanges')}</Text>
            {diff.changes.map((c) => {
                switch (c.kind) {
                    case 'owner':
                        return row('owner', t('vaultApprovals.policyOwner'), `${c.before ?? none} → ${c.after ?? none}`);
                    case 'approvers':
                        return row(
                            'approvers',
                            t('vaultApprovals.policyApprovers'),
                            `${c.before.join(', ') || none} → ${c.after.join(', ') || none}`,
                        );
                    case 'builds':
                        return (
                            <RNView key="builds">
                                {c.added.length > 0
                                    ? row('added', t('vaultApprovals.policyBuilds'), t('vaultApprovals.policyBuildAdded', { builds: c.added.join(', ') }))
                                    : null}
                                {c.removed.length > 0
                                    ? row('removed', t('vaultApprovals.policyBuilds'), t('vaultApprovals.policyBuildRemoved', { builds: c.removed.join(', ') }))
                                    : null}
                            </RNView>
                        );
                    case 'gate':
                        return row(c.op, t(OP_LABEL[c.op]), `${gateText(c.before, t)} → ${gateText(c.after, t)}`);
                    case 'followsUpdates':
                        return row('updates', t('vaultApprovals.policyFollowsUpdates'), `${yesNo(c.before)} → ${yesNo(c.after)}`);
                }
            })}
            <Text style={styles.summaryText}>
                {t(diff.other ? 'vaultApprovals.policyOtherChanges' : 'vaultApprovals.policyNothingElse')}
            </Text>
        </RNView>
    );
}
