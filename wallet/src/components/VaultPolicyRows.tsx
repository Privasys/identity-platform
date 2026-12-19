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
import { BuildLines } from '@/components/VaultBuildText';
import {
    buildViews,
    machineLimit,
    PERSON_OPS,
    policyDiff,
    policyFacts,
    type Approver,
    type BuildView,
    type Gate,
    type MachineLimit,
    type PersonOp,
    type RulesChange,
} from '@/services/vault-policy-view';
import { escapeHiddenChars } from '@/utils/hidden-chars';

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

/** An approver as the card names it: a phone or a security key says so. */
function approverText(a: Approver, t: TFunction): string {
    if (a.kind === 'phone') return t('vaultApprovals.approverPhone', { label: a.label });
    if (a.kind === 'security-key') return t('vaultApprovals.approverSecurityKey', { label: a.label });
    return a.label;
}

/** The easiest way to change the rules, in a line: who may ask, and what they need. */
function rulesChangeText(c: RulesChange | null, t: TFunction): string {
    if (!c) return t('vaultApprovals.policyGateNone');
    const needs: string[] = [];
    if (c.ownApproval) needs.push(t('vaultApprovals.policyRulesOwnApproval'));
    for (const a of c.approvals) {
        needs.push(t('vaultApprovals.policyRulesApprovals', { count: a.count, of: a.of.join(', ') || t('common.none') }));
    }
    if (needs.length === 0) needs.push(t('vaultApprovals.policyRulesNoApproval'));
    return `${c.callers.join(', ') || t('common.none')}: ${needs.join(', ')}`;
}

/** Which machines may have the key, in a line: the machines' identities as the attestation server reports them. */
function machinesText(limit: MachineLimit, t: TFunction): string {
    const any = t('vaultApprovals.policyMachinesAny');
    switch (limit.kind) {
        case 'any':
            return any;
        case 'only':
            return limit.machines.join(LINE);
        case 'per-build':
            return limit.builds
                .map((b) => t('vaultApprovals.policyMachinesOfBuild', { build: b.build, machines: b.machines.length > 0 ? b.machines.join(', ') : any }))
                .join(LINE);
    }
}

const LINE = String.fromCharCode(10);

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
                            {/* Written so that what is not seen shows: the rules read as they are. */}
                            {escapeHiddenChars(JSON.stringify(newPolicy, null, 2))}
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
            {facts.providers.length > 0 ? row('providers', t('vaultApprovals.policyProviders'), facts.providers.join(', ')) : null}
            {facts.approverList.length > 0
                ? row('approvers', t('vaultApprovals.policyApprovers'), facts.approverList.map((a) => approverText(a, t)).join(', '))
                : null}
            {row('rulesChange', t('vaultApprovals.policyRulesChange'), rulesChangeText(facts.rulesChange, t))}
            {facts.builds.length > 0 ? (
                <RNView key="builds" style={styles.row} testID="vault-policy-builds">
                    <Text style={styles.label}>{t('vaultApprovals.policyBuilds')}</Text>
                    <BuildLines
                        builds={buildViews(facts.builds, facts.buildReqs, facts.buildReqs)}
                        line={(text) => text}
                        style={styles.value}
                    />
                </RNView>
            ) : (
                row('builds', t('vaultApprovals.policyBuilds'), t('common.none'))
            )}
            {/* Shown only when the rules limit the machines: with no limit,
                any machine running one of the builds above may have the key. */}
            {(() => {
                const limit = machineLimit(facts);
                if (limit.kind === 'any') return null;
                return row(
                    'machines',
                    t(limit.kind === 'only' ? 'vaultApprovals.policyMachinesOnly' : 'vaultApprovals.policyMachines'),
                    machinesText(limit, t),
                );
            })()}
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
    const buildRow = (key: string, builds: BuildView[], line: (text: string) => string) => (
        <RNView key={key} style={styles.row} testID={`vault-policy-builds-${key}`}>
            <Text style={styles.label}>{t('vaultApprovals.policyBuilds')}</Text>
            <BuildLines builds={builds} line={line} style={styles.value} />
        </RNView>
    );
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
                    case 'providers':
                        return row(
                            'providers',
                            t('vaultApprovals.policyProviders'),
                            `${c.before.join(', ') || none} → ${c.after.join(', ') || none}`,
                        );
                    case 'rulesChange':
                        return row(
                            'rulesChange',
                            t('vaultApprovals.policyRulesChange'),
                            `${rulesChangeText(c.before, t)} → ${rulesChangeText(c.after, t)}`,
                        );
                    case 'builds':
                        return (
                            <RNView key="builds">
                                {/* Each build on its line, with its network rules:
                                    what goes and what stays, so two builds of one
                                    image that differ only there are told apart. */}
                                {c.removed.length > 0
                                    ? buildRow('removed', c.removed, (builds) => t('vaultApprovals.policyBuildRemoved', { builds }))
                                    : null}
                                {c.added.length > 0
                                    ? buildRow('added', c.added, (builds) => t('vaultApprovals.policyBuildAdded', { builds }))
                                    : null}
                                {c.kept.length > 0
                                    ? buildRow('kept', c.kept, (builds) => t('vaultApprovals.policyBuildKept', { builds }))
                                    : null}
                                {/* An added build whose short label reads like another
                                    build's: said plainly, with its full digests. */}
                                {c.lookalikes.length > 0 ? (
                                    <RNView style={styles.warnBox} testID="vault-policy-build-lookalike">
                                        <Text style={styles.warnText}>{t('vaultApprovals.policyBuildLookalike')}</Text>
                                        {c.lookalikes.map((full) => (
                                            <Text key={full} style={styles.warnMono} selectable>
                                                {full}
                                            </Text>
                                        ))}
                                    </RNView>
                                ) : null}
                            </RNView>
                        );
                    case 'machines':
                        return row(
                            'machines',
                            t('vaultApprovals.policyMachines'),
                            `${machinesText(c.before, t)} → ${machinesText(c.after, t)}`,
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
