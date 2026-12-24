// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One pending vault approval: what it is for, the vaults it runs on as their
 * published release, what it binds, and Decline and Approve. Approve is offered
 * only once the request has passed its check (services/vault-request-check);
 * anything else is said plainly and leaves only Decline.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { ActivityIndicator, Linking, Pressable, ScrollView, View as RNView } from 'react-native';

import { taskStyles } from '@/components/task-styles';
import { Text, usePalette } from '@/components/Themed';
import { vaultApprovalStyles } from '@/components/vault-approval-styles';
import { AppPolicyRows } from '@/components/AppPolicyRows';
import { PromoteEgressRows } from '@/components/PromoteEgressRows';
import { shownEgress } from '@/services/vault-egress';
import { VaultPolicyRows } from '@/components/VaultPolicyRows';
import type { ReleaseProvenance } from '@/services/release-provenance';
import { AV_GENESIS_OP } from '@/services/av-genesis';
import type { VaultApprovalRequest } from '@/services/vault-approval-api';
import { vaultApprovalCopy } from '@/services/vault-approval-copy';
import { describeVaultHandle } from '@/services/vault-approval-batch';
import { lookupVaultBatchAppName } from '@/services/vault-batch-lookup';
import { appNameOrHost } from '@/utils/hidden-chars';
import { idLabel } from '@/utils/id-label';
import { APP_RECOVERY_OP, checkMemberDestroyed, isAppPolicy, MEMBER_DESTROYED_OP } from '@/services/vault-approval-check';
import { checkAllowsApproval, type VaultCheck } from '@/services/vault-request-check';

/**
 * The name of the app a signed handle belongs to, looked up by the id inside
 * the handle: undefined while asking (or for a handle naming no app), null
 * when the control plane does not confirm it. Never the initiator's context.
 */
function useHandleAppName(appId: string | undefined): string | null | undefined {
    const [looked, setLooked] = useState<{ id: string; name: string | null } | null>(null);
    useEffect(() => {
        if (!appId) return;
        let live = true;
        lookupVaultBatchAppName(appId).then(
            (name) => live && setLooked({ id: appId, name }),
            () => live && setLooked({ id: appId, name: null }),
        );
        return () => {
            live = false;
        };
    }, [appId]);
    return appId && looked?.id === appId ? looked.name : undefined;
}

function shortHandle(handle: string): string {
    const parts = handle.split('/');
    return parts.length >= 2 ? `${parts[1].slice(0, 12)}…` : handle;
}
function shortHex(hex: string, t: TFunction): string {
    if (!hex) return t('common.none');
    return hex.length > 20 ? `${hex.slice(0, 10)}…${hex.slice(-6)}` : hex;
}

/** A key's own name within its app: its kind and generation, e.g. "storage-kek/v2". */
function shortKeyName(handle: string): string {
    const parts = handle.split('/').filter(Boolean);
    return parts.length >= 2 ? parts.slice(-2).join('/') : handle;
}

/** Human countdown to expiry (expires_at is epoch seconds). */
function formatRemaining(expiresAtSec: number, nowMs: number, t: TFunction): string {
    const secs = Math.max(0, Math.round(expiresAtSec - nowMs / 1000));
    if (secs <= 0) return t('vaultApprovals.expired');
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    // Two separate keys rather than an optional minutes clause: the unit
    // order and spacing differ by language.
    return m > 0
        ? t('vaultApprovals.expiresInMinutes', { minutes: m, seconds: s })
        : t('vaultApprovals.expiresInSeconds', { count: s });
}

/** A tappable row that opens a release / compare URL in the browser. */
function ReleaseLinkRow({
    icon,
    label,
    value,
    url,
}: {
    icon: keyof typeof Ionicons.glyphMap;
    label: string;
    value: string;
    url: string;
}) {
    const p = usePalette();
    const styles = useMemo(() => vaultApprovalStyles(p), [p]);
    return (
        <Pressable style={styles.row} onPress={() => void Linking.openURL(url)}>
            <Text style={styles.label}>{label}</Text>
            <RNView style={styles.linkValueWrap}>
                <Text style={styles.linkValue} numberOfLines={1}>
                    {value}
                </Text>
                <Ionicons name={icon} size={13} color={p.infoText} />
                <Ionicons name="open-outline" size={13} color={p.infoText} />
            </RNView>
        </Pressable>
    );
}

export function VaultApprovalCard({
    req,
    check,
    provenance,
    now,
    highlighted,
    busy,
    onDecline,
    onApprove,
}: {
    req: VaultApprovalRequest;
    /** The request's check; undefined for an app's own approval that holds. */
    check: VaultCheck | undefined;
    /** The published release and code changes of a promote, once fetched. */
    provenance: ReleaseProvenance | undefined;
    /** The time the countdown is shown at, in milliseconds. */
    now: number;
    highlighted: boolean;
    busy: boolean;
    onDecline: () => void;
    onApprove: () => void;
}) {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => vaultApprovalStyles(p), [p]);
    const task = useMemo(() => taskStyles(p), [p]);

    const remaining = formatRemaining(req.expires_at, now, t);
    const urgent = req.expires_at - now / 1000 < 60;
    const s = req.summary;
    // A destroyed member's statement: everything shown comes from the
    // statement's bytes, which the approval binds, never from the caller's
    // display context (the control plane, which the statement keeps out).
    const isDestroyed = s.operation === MEMBER_DESTROYED_OP;
    const statement = isDestroyed ? checkMemberDestroyed(req.vault_op, s, Math.floor(now / 1000)) : null;
    // The app is the one the signed handle belongs to, named by the control
    // plane for that id; the initiator's app_name is never the subject.
    const handleApp = describeVaultHandle(s.handle).appId;
    const looked = useHandleAppName(isDestroyed ? undefined : handleApp);
    const unconfirmed = !!handleApp && looked === null;
    const subject = isDestroyed
        ? (statement?.groupName ?? '')
        : s.operation === AV_GENESIS_OP
          ? t('vaultApprovals.avGenesisSubject')
          : handleApp
            ? unconfirmed
                ? t('vaultApprovals.batchNameUnconfirmed')
                : looked === undefined
                  ? '…'
                  : (appNameOrHost(looked, idLabel(handleApp, 16)) ?? idLabel(handleApp, 16))
            : shortHandle(s.handle);
    const baseCopy = vaultApprovalCopy(isDestroyed ? { operation: s.operation } : { operation: s.operation, app_name: handleApp });
    const copy = statement?.withdrawn
        ? { title: 'vaultApprovals.approveMemberWithdrawn', explain: 'vaultApprovals.explainMemberWithdrawn' }
        : baseCopy;
    // An app's own policy: its handle is a namespace, not a key, and its
    // digest is the document's, not a measurement.
    const isPolicy = isAppPolicy(s.operation);
    // A Drive tenant recovery: what it grants is shown in its own rows.
    const isRecovery = s.operation === APP_RECOVERY_OP;
    const isReshare = s.operation === 'reshare';
    const isKeyRules = s.operation === 'update_policy_from';
    const isKeyCreate = s.operation === 'create';
    const isOldKeyDelete = s.operation === 'delete_after';
    // The attribute verifier's genesis: named by the wallet, never by the request.
    const isAvGenesis = s.operation === AV_GENESIS_OP;
    // Who approves: this device as the key's holder (its own approval key), or
    // the account's sign-in. The two often arrive one after the other for the
    // same change, and must never look alike.
    const asHolder = /^[0-9a-f]{64}$/.test(String(s.binding?.approver ?? ''));
    const bound = !!s.binding;
    const canApprove = !busy && checkAllowsApproval(check);
    // A promote's network line; none on a host's own data key unless it warns.
    const egress = check?.kind === 'ok' ? shownEgress(check.egress, describeVaultHandle(s.handle).kind === 'host') : null;
    return (
        <RNView style={[styles.card, highlighted && styles.cardHighlighted]}>
            <RNView style={styles.cardHeader}>
                <RNView style={styles.cardTitleWrap}>
                    <RNView style={styles.cardIcon}>
                        <Ionicons name={asHolder ? 'phone-portrait' : 'key'} size={16} color={p.infoText} />
                    </RNView>
                    <Text style={styles.cardTitle}>{t(copy.title)}</Text>
                </RNView>
                <RNView style={[styles.ttlPill, urgent && styles.ttlPillUrgent]}>
                    <Ionicons name="time-outline" size={12} color={urgent ? p.warnText : p.infoText} />
                    <Text style={[styles.ttlText, urgent && styles.ttlTextUrgent]}>{remaining}</Text>
                </RNView>
            </RNView>

            {bound ? (
                <RNView style={[styles.row, asHolder && { backgroundColor: p.infoBg, borderRadius: 8, paddingHorizontal: 8 }]} testID={asHolder ? 'vault-card-as-holder' : 'vault-card-as-account'}>
                    <Text style={styles.label}>{t('vaultApprovals.approvingAs')}</Text>
                    <Text style={[styles.value, asHolder && { fontWeight: '600' }]}>
                        {t(asHolder ? 'vaultApprovals.approvingAsHolder' : 'vaultApprovals.approvingAsAccount')}
                    </Text>
                </RNView>
            ) : null}
            {asHolder ? <Text style={styles.plain}>{t('vaultApprovals.holderNote')}</Text> : null}

            {/* Subject: the app (friendly name if the initiator supplied it),
                then the plain-language action. */}
            <Text style={[styles.subject, unconfirmed && { color: p.warnText }]} testID="vault-approval-subject">
                {unconfirmed ? `${subject} · ${idLabel(handleApp!, 16)}` : subject}
            </Text>
            <Text style={styles.plain}>{t(copy.explain)}</Text>

            {/* The vaults this approval is for, as their published release,
                and for a key renewal the new vaults; anything else is said
                plainly and leaves only Decline. */}
            {check?.kind === 'ok' ? (
                <>
                    <ReleaseLinkRow
                        icon='shield-checkmark-outline'
                        label={t('vaultApprovals.vaultRelease')}
                        value={t(check.release.dev ? 'vaultApprovals.vaultReleaseNameDev' : 'vaultApprovals.vaultReleaseName', {
                            version: check.release.version,
                        })}
                        url={check.release.url}
                    />
                    {check.quorum ? (
                        <RNView style={styles.row}>
                            <Text style={styles.label}>{t('vaultApprovals.newVaults')}</Text>
                            <Text style={styles.value}>
                                {t('vaultApprovals.reshareQuorum', {
                                    threshold: check.quorum.threshold,
                                    vaults: check.quorum.vaults,
                                })}
                            </Text>
                        </RNView>
                    ) : null}
                    {/* Which platform those vaults are on: a test vault and a
                        production one may run the same release. */}
                    {check.platform ? (
                        <RNView style={styles.row} testID='vault-check-platform'>
                            <Text style={styles.label}>{t('vaultApprovals.vaultPlatform')}</Text>
                            <Text style={styles.value}>
                                {check.platform.kind === 'default'
                                    ? t('vaultApprovals.platformProduction')
                                    : check.platform.kind === 'named'
                                      ? check.platform.domain
                                      : t('vaultApprovals.platformUnknown')}
                            </Text>
                        </RNView>
                    ) : null}
                </>
            ) : check?.kind === 'checking' ? (
                <RNView style={styles.row}>
                    <Text style={styles.label}>{t('vaultApprovals.vaultRelease')}</Text>
                    <ActivityIndicator size='small' color={p.infoText} />
                </RNView>
            ) : check ? (
                <RNView style={styles.warnBox} testID='vault-check-refused'>
                    <Text style={styles.warnText}>
                        {check.kind === 'mismatch'
                            ? t('vaultApprovals.reshareMismatch')
                            : check.kind === 'crossPlatform'
                              ? t(isAvGenesis ? 'vaultApprovals.avGenesisCrossPlatform' : 'vaultApprovals.reshareCrossPlatform')
                              : check.kind === 'unpublished'
                                ? isAvGenesis
                                    ? t('vaultApprovals.avGenesisUnpublished')
                                    : isReshare
                                    ? t('vaultApprovals.reshareUnpublished')
                                    : t('vaultApprovals.vaultsUnpublished')
                                : t('vaultApprovals.reshareUnreachable')}
                    </Text>
                    {check.kind === 'unpublished' ? (
                        <Text style={styles.warnMono} selectable>
                            {check.build}
                        </Text>
                    ) : null}
                </RNView>
            ) : null}

            {/* The attribute verifier's genesis: every value from the bound
                genesis object, which the binding's target is the digest of. */}
            {check?.kind === 'ok' && check.avGenesis ? (
                <AvGenesisRows av={check.avGenesis} target={s.binding?.target ?? ''} styles={styles} />
            ) : null}

            {/* The delete of an old key: the key that replaces it, which the
                delete waits for. */}
            {check?.kind === 'ok' && check.successor ? (
                <RNView style={styles.row} testID="vault-approval-successor">
                    <Text style={styles.label}>{t('vaultApprovals.replacedBy')}</Text>
                    <Text style={styles.value}>{shortKeyName(check.successor)}</Text>
                </RNView>
            ) : null}

            {/* A change to a key's rules: the rules it installs, which are what
                the approval binds. */}
            {check?.kind === 'ok' && check.newPolicy !== undefined ? (
                <VaultPolicyRows
                    newPolicy={check.newPolicy}
                    currentPolicy={check.currentPolicy}
                    showFullRules={isKeyRules || isKeyCreate}
                />
            ) : null}

            {s.summary && !isDestroyed ? (
                <RNView style={styles.summaryBox}>
                    <Text style={styles.summaryLabel}>
                        {isPolicy ? t('vaultApprovals.policyContents') : t('vaultApprovals.operationContents')}
                    </Text>
                    <Text style={styles.summaryText}>{s.summary}</Text>
                </RNView>
            ) : null}

            {/* An app policy on the current text carries its document, which
                the check found to be exactly what the approval binds. */}
            {isPolicy && typeof s.document === 'string' ? (
                <AppPolicyRows document={s.document} currentDocument={s.current_document} />
            ) : null}
            {isPolicy && typeof s.document === 'string' ? (
                <RNView style={styles.summaryBox} testID="vault-app-policy-document">
                    <Text style={styles.summaryLabel}>{t('vaultApprovals.policyDocument')}</Text>
                    <ScrollView style={styles.rulesScroll} nestedScrollEnabled>
                        <Text style={styles.rulesText} selectable>
                            {prettyDocument(s.document)}
                        </Text>
                    </ScrollView>
                </RNView>
            ) : null}

            {/* A recovery on the current text: what it grants, which the check
                found to be exactly what the approval binds. */}
            {isRecovery && s.recovery ? (
                <RNView testID="vault-app-recovery">
                    <RNView style={styles.row}>
                        <Text style={styles.label}>{t('vaultApprovals.recoverySpace')}</Text>
                        <Text style={styles.value} selectable>
                            {s.recovery.tenant_id}
                        </Text>
                    </RNView>
                    <RNView style={styles.row}>
                        <Text style={styles.label}>{t('vaultApprovals.recoveryGrantee')}</Text>
                        <Text style={styles.value} numberOfLines={1} ellipsizeMode="middle" selectable>
                            {s.recovery.grantee_sub}
                        </Text>
                    </RNView>
                    <RNView style={styles.row}>
                        <Text style={styles.label}>{t('vaultApprovals.recoveryDuration')}</Text>
                        <Text style={styles.value}>{t('appLock.minutes', { count: Math.ceil(s.recovery.ttl_seconds / 60) })}</Text>
                    </RNView>
                    <RNView style={styles.summaryBox}>
                        <Text style={styles.summaryLabel}>{t('vaultApprovals.recoveryReason')}</Text>
                        <Text style={styles.summaryText}>{s.recovery.reason}</Text>
                    </RNView>
                </RNView>
            ) : null}

            {/* A destroyed member's statement, as signed: the group, the
                member, the evidence, and what it changes. */}
            {statement ? (
                <RNView testID="vault-member-destroyed">
                    <RNView style={styles.row}>
                        <Text style={styles.label}>{t('vaultApprovals.memberGroup')}</Text>
                        <Text style={styles.value} selectable>
                            {statement.groupName}
                        </Text>
                    </RNView>
                    <RNView style={styles.row}>
                        <Text style={styles.label}>{t('vaultApprovals.memberName')}</Text>
                        <Text style={styles.value} selectable>
                            {statement.memberName}
                        </Text>
                    </RNView>
                    <RNView style={styles.row}>
                        <Text style={styles.label}>{t('vaultApprovals.memberAddress')}</Text>
                        <Text style={styles.mono} selectable>
                            {statement.endpoint}
                        </Text>
                    </RNView>
                    {statement.memberId === null ? <Text style={styles.plain}>{t('vaultApprovals.memberByAddressOnly')}</Text> : null}
                    <RNView style={styles.summaryBox}>
                        <Text style={styles.summaryLabel}>{t('vaultApprovals.memberEvidence')}</Text>
                        <Text style={styles.summaryText}>{statement.evidence}</Text>
                    </RNView>
                    <RNView style={styles.summaryBox} testID="vault-member-effect">
                        <Text style={styles.summaryLabel}>{t('vaultApprovals.memberEffect')}</Text>
                        <Text style={styles.summaryText}>
                            {statement.withdrawn
                                ? t('vaultApprovals.memberWithdrawnEffect', { member: statement.memberName, group: statement.groupName })
                                : statement.remaining.length === 0
                                  ? t('vaultApprovals.memberNoneRemain')
                                  : t('vaultApprovals.memberDestroyedEffect', {
                                      group: statement.groupName,
                                      members: statement.remaining.map((r) => r.name).join(', '),
                                  })}
                        </Text>
                    </RNView>
                </RNView>
            ) : null}

            {s.version && !isPolicy && !isDestroyed ? (
                <RNView style={styles.row}>
                    <Text style={styles.label}>{t('vaultApprovals.version')}</Text>
                    <Text style={styles.value}>{s.version}</Text>
                </RNView>
            ) : null}

            {/* Published release and the exact code changes since the last
                promoted version, from the control plane's catalogue (verified
                by Privasys), so the holder can read the diff before approving
                an upgrade. */}
            {provenance ? <ProvenanceRows provenance={provenance} /> : null}
            {egress ? (
                <PromoteEgressRows egress={egress} rowStyle={styles.row} labelStyle={styles.label} valueStyle={styles.value} />
            ) : null}
            {s.key_type && !isPolicy && !isDestroyed ? (
                <RNView style={styles.row}>
                    <Text style={styles.label}>{t('vaultApprovals.keyType')}</Text>
                    <Text style={styles.value}>{s.key_type}</Text>
                </RNView>
            ) : null}
            {!isPolicy && !isDestroyed ? (
                <RNView style={styles.row}>
                    <Text style={styles.label}>{t('vaultApprovals.appKey')}</Text>
                    <Text style={styles.value} numberOfLines={1} ellipsizeMode="middle">
                        {shortHandle(s.handle)}
                    </Text>
                </RNView>
            ) : null}
            {typeof s.policy_version === 'number' && !isDestroyed ? (
                <RNView style={styles.row}>
                    <Text style={styles.label}>{t('vaultApprovals.policyVersion')}</Text>
                    <Text style={styles.value}>{s.policy_version}</Text>
                </RNView>
            ) : null}
            {/* A renewal's digest is its resharing context, not a measurement:
                the release row above says what it binds. The delete of an old
                key binds the key that replaces it, which the row above names. */}
            {s.measurement && !isReshare && !isOldKeyDelete && !isRecovery && !isDestroyed ? (
                <RNView style={styles.row}>
                    <Text style={styles.label}>
                        {isPolicy
                            ? t('vaultApprovals.policyDocument')
                            : isKeyRules || isKeyCreate
                              ? t('vaultApprovals.rulesFingerprint')
                              : s.operation === 'retire_tee'
                                ? t('vaultApprovals.retiredMeasurement')
                                : t('vaultApprovals.newMeasurement')}
                    </Text>
                    <Text style={styles.mono}>{shortHex(s.measurement, t)}</Text>
                </RNView>
            ) : null}
            <RNView style={[task.actions, styles.cardActions]}>
                <Pressable
                    style={[task.declineButton, busy && task.buttonIdle]}
                    disabled={busy}
                    onPress={onDecline}
                    accessibilityRole="button"
                    testID="vault-approval-decline"
                >
                    <Text style={task.declineButtonText}>{t('appForm.action.decline')}</Text>
                </Pressable>
                <Pressable
                    style={[task.affirmButton, styles.affirmRow, !canApprove && task.buttonIdle]}
                    disabled={!canApprove}
                    onPress={() => {
                        if (canApprove) onApprove();
                    }}
                    accessibilityRole="button"
                    accessibilityState={{ disabled: !canApprove }}
                    testID="vault-approval-approve"
                >
                    {busy ? (
                        <ActivityIndicator color={p.onGreen} />
                    ) : (
                        <>
                            <Ionicons name="finger-print" size={18} color={p.onGreen} />
                            <Text style={task.affirmButtonText}>{t('attestation.approve')}</Text>
                        </>
                    )}
                </Pressable>
            </RNView>
        </RNView>
    );
}

/** A promote's published release, and the code changes since the version before it. */
function ProvenanceRows({ provenance }: { provenance: ReleaseProvenance }) {
    const { t } = useTranslation();
    const rel = provenance.workload_release;
    const relLabel = provenance.version?.label ?? rel?.label;
    return (
        <>
            {rel?.url ? (
                <ReleaseLinkRow
                    icon="cube-outline"
                    label={t('vaultApprovals.publishedRelease')}
                    value={relLabel ?? t('serviceDetail.view')}
                    url={rel.url}
                />
            ) : null}
            {provenance.previous?.compare_url ? (
                <ReleaseLinkRow
                    icon="git-compare-outline"
                    label={t('vaultApprovals.codeChanges')}
                    value={
                        provenance.previous.label && relLabel
                            ? `${provenance.previous.label} → ${relLabel}`
                            : t('vaultApprovals.viewDiff')
                    }
                    url={provenance.previous.compare_url}
                />
            ) : null}
        </>
    );
}

/** A policy document laid out to read; as sent when it is not JSON. */
function prettyDocument(doc: string): string {
    try {
        return JSON.stringify(JSON.parse(doc), null, 2);
    } catch {
        return doc;
    }
}

/** What an attribute verifier's genesis creates, and where. */
function AvGenesisRows({
    av,
    target,
    styles,
}: {
    av: NonNullable<Extract<VaultCheck, { kind: 'ok' }>['avGenesis']>;
    target: string;
    styles: ReturnType<typeof vaultApprovalStyles>;
}) {
    const { t } = useTranslation();
    const g = av.genesis;
    const handles = g.handles.join(', ');
    return (
        <RNView testID="vault-av-genesis">
            <RNView style={styles.row}>
                <Text style={styles.label}>{t('vaultApprovals.avGenesisApp')}</Text>
                <Text style={styles.value}>
                    {t(av.platform === 'production' ? 'vaultApprovals.avGenesisAppProduction' : 'vaultApprovals.avGenesisAppTest')}
                </Text>
            </RNView>
            <ReleaseLinkRow
                icon="shield-checkmark-outline"
                label={t('vaultApprovals.avGenesisRelease')}
                value={av.release.tag}
                url={av.release.url}
            />
            <RNView style={styles.row}>
                <Text style={styles.label}>{t('vaultApprovals.avGenesisGroup')}</Text>
                <Text style={styles.value} selectable>{g.constellation_id}</Text>
            </RNView>
            <RNView style={styles.row}>
                <Text style={styles.label}>{t('vaultApprovals.avGenesisVaults', { count: g.n })}</Text>
                <RNView style={{ flexShrink: 1 }}>
                    {g.members.map((m) => (
                        <Text key={m.member_id} style={styles.value} selectable>
                            {m.endpoint}
                        </Text>
                    ))}
                </RNView>
            </RNView>
            <RNView style={styles.row}>
                <Text style={styles.label}>{t('vaultApprovals.avGenesisKeys')}</Text>
                <Text style={styles.value} selectable>{handles}</Text>
            </RNView>
            <Text style={styles.plain}>{t('vaultApprovals.avGenesisNewKey')}</Text>
            <RNView style={styles.row}>
                <Text style={styles.label}>{t('vaultApprovals.avGenesisDigest')}</Text>
                <Text style={styles.value} selectable>{target.slice(0, 16)}</Text>
            </RNView>
        </RNView>
    );
}
