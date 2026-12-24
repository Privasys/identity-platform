// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Vault approvals screen.
 *
 * Lists pending vault operations (a promote/export the user initiated from the
 * CLI/portal) that need a fresh, operation-bound hardware approval. The live set
 * is held in stores/vaultApprovals (shared with the Home banner); each entry was
 * learned by its capability (vault_op) from a push or the notification tray. The
 * wallet resolves which of its on-device pairwise credentials the request targets
 * and signs the operation-bound WebAuthn challenge after an explicit biometric
 * gate. A request whose approver is the holder of this phone's holder record is
 * signed instead with this phone's approval key, which asks for its own Face ID
 * (services/holder).
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { router, useLocalSearchParams } from 'expo-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ScrollView, Pressable, View as RNView, Alert, ActivityIndicator, RefreshControl } from 'react-native';

import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, usePalette } from '@/components/Themed';
import { vaultApprovalStyles } from '@/components/vault-approval-styles';
import { VaultApprovalCard } from '@/components/VaultApprovalCard';
import { VaultBatchCard } from '@/components/VaultBatchCard';
import { freshBiometric } from '@/services/biometrics';
import { approveAsHolder, isApprovalCancelled, isHolderApproval } from '@/services/holder';
import { fetchReleaseProvenance, type ReleaseProvenance } from '@/services/release-provenance';
import {
    approveVaultApproval,
    describeApprovalMismatch,
    resolveApprovalCredential,
    type VaultApprovalRequest,
} from '@/services/vault-approval-api';
import { provenanceTarget } from '@/services/vault-approval-batch';
import { vaultApprovalCopy } from '@/services/vault-approval-copy';
import { forgetPublishedReleases } from '@/services/vault-reshare';
import {
    checkVaultRequest,
    isSettledCheck,
    needsVaultCheck,
    vaultCheckFor,
    type VaultCheck,
} from '@/services/vault-request-check';
import { notify } from '@/stores/notice';
import { useServiceSessionsStore } from '@/stores/service-sessions';
import { useVaultApprovalsStore } from '@/stores/vaultApprovals';
import { useActiveRoute } from '@/utils/active-route';

/** One route, as the deep link names it: a batch id opens that list's card. */
export default function VaultApprovalsRoute() {
    const { batch_id: batchId } = useLocalSearchParams<{ batch_id?: string }>();
    return batchId ? <VaultBatchCard key={String(batchId)} batchId={String(batchId)} /> : <VaultApprovalsScreen />;
}

function VaultApprovalsScreen() {
    // A list screen: while it is up, a fresh push has nothing to add beyond the
    // store update that precedes it, so the dispatcher skips the route push
    // rather than stacking another copy of this same view.
    useActiveRoute('/vault-approvals');
    const params = useLocalSearchParams<{ vault_op?: string }>();
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => vaultApprovalStyles(p), [p]);

    const pending = useVaultApprovalsStore((s) => s.pending);
    const decline = useVaultApprovalsStore((s) => s.decline);
    const loading = useVaultApprovalsStore((s) => s.loading);
    const discover = useVaultApprovalsStore((s) => s.discover);
    const remember = useVaultApprovalsStore((s) => s.remember);
    const forget = useVaultApprovalsStore((s) => s.forget);
    const batchIds = useVaultApprovalsStore((s) => s.batchIds);

    const [refreshing, setRefreshing] = useState(false);
    const [approvingOp, setApprovingOp] = useState<string | null>(null);
    const [now, setNow] = useState(() => Date.now());
    // Release provenance keyed by vault_op — fetched from mgmt (public) for each
    // promote that carries app_id + version_id, so the user can open the
    // published release and the exact code diff before approving.
    const [provenance, setProvenance] = useState<Record<string, ReleaseProvenance>>({});

    useEffect(() => {
        let cancelled = false;
        for (const req of pending) {
            // The app is the one the signed handle belongs to, never the
            // initiator's app_id.
            const target = provenanceTarget(req.summary);
            if (!target || provenance[req.vault_op] !== undefined) continue;
            void fetchReleaseProvenance(target.appId, target.versionId).then((p) => {
                if (!cancelled && p) {
                    setProvenance((prev) => ({ ...prev, [req.vault_op]: p }));
                }
            });
        }
        return () => {
            cancelled = true;
        };
    }, [pending, provenance]);

    // Key renewals and the other approvals, checked before Approve is offered. Each
    // is checked once; a pull to refresh checks again the ones that could not
    // be approved (GitHub unreachable, or a release published since).
    const [checks, setChecks] = useState<Record<string, VaultCheck>>({});
    const started = useRef(new Set<string>());
    const [recheck, setRecheck] = useState(0);
    useEffect(() => {
        for (const req of pending) {
            if (!needsVaultCheck(req) || started.current.has(req.vault_op)) continue;
            started.current.add(req.vault_op);
            void checkVaultRequest(req).then((c) => setChecks((prev) => ({ ...prev, [req.vault_op]: c })));
        }
    }, [pending, recheck]);
    const recheckUnsettled = useCallback(() => {
        forgetPublishedReleases();
        setChecks((prev) => {
            const kept: Record<string, VaultCheck> = {};
            for (const [op, c] of Object.entries(prev)) {
                if (isSettledCheck(c)) kept[op] = c;
                else started.current.delete(op);
            }
            return kept;
        });
        setRecheck((n) => n + 1);
    }, []);

    // Arriving via a push deep-link: register that capability. Then ALWAYS ask
    // the IdP what else is pending for this identity — opening this screen is
    // the user saying "show me my approvals", and a request whose push never
    // arrived would otherwise be invisible here until it expired.
    useEffect(() => {
        if (params.vault_op) remember(params.vault_op);
        void discover();
    }, [params.vault_op, remember, discover]);

    // Tick so the expiry countdown stays live.
    useEffect(() => {
        const id = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(id);
    }, []);

    // Pull-to-refresh discovers too, so a user who was never pushed can simply
    // pull down to find the request.
    const onRefresh = useCallback(async () => {
        setRefreshing(true);
        recheckUnsettled();
        await discover();
        setRefreshing(false);
    }, [discover, recheckUnsettled]);

    const approve = useCallback(
        async (req: VaultApprovalRequest) => {
            // A holder approval: the approval key asks for its own Face ID, with
            // the card's title, for this signature alone.
            const holder = isHolderApproval(req);
            const credential = holder ? undefined : resolveApprovalCredential(req);
            if (!holder && !credential) {
                Alert.alert(
                    t('vaultApprovals.wrongDeviceTitle'),
                    t('vaultApprovals.wrongDeviceBody', { detail: describeApprovalMismatch(req) }),
                );
                return;
            }
            // One fresh biometric for the whole approval. On iOS the
            // operation-bound signature (approveVaultApproval → NativeKeys.sign)
            // is itself Face ID-gated by the Secure Enclave, so a separate
            // expo prompt here made it two; authenticating our own signing
            // context instead lets that signature ride this same Face ID. On
            // Android the hardware signature doesn't prompt again, so the OS
            // biometric shown here is already the only one.
            // Strong on Android: the time-bound AUTH_BIOMETRIC_STRONG signing
            // key needs it for the signature that follows (freshBiometric).
            if (credential) {
                const approved = await freshBiometric(t('vaultApprovals.biometricPrompt'), t('common.cancel'));
                if (!approved) return;
            }

            setApprovingOp(req.vault_op);
            try {
                if (credential) await approveVaultApproval(req, credential);
                else await approveAsHolder(req, t(vaultApprovalCopy(req.summary).title));
                // Audit trail: a one-shot, operation-bound authentication.
                useServiceSessionsStore.getState().record({
                    serviceKey: 'privasys-enclave-vault',
                    displayName: t('vaultApprovals.enclaveVault'),
                    kind: 'approval',
                    identity: 'privasys-id',
                    rpId: req.options.publicKey.rpId ?? 'privasys.id',
                    origin: 'privasys.id',
                    channel: 'push',
                    startedAt: Date.now(),
                    oneShot: true,
                    detail:
                        req.summary.operation === 'promote'
                            ? t('vaultApprovals.detailPromote', { handle: req.summary.handle })
                            : req.summary.operation === 'export'
                              ? t('vaultApprovals.detailExport', { handle: req.summary.handle })
                              : t('vaultApprovals.detailOther', { handle: req.summary.handle })
                });
                // Approved: the request drops off the pending list, which is the
                // confirmation. No success popup — the biometric prompt was the
                // deliberate action, and the terminal continues on its own.
                forget(req.vault_op);
            } catch (e: any) {
                if (isApprovalCancelled(e)) return;
                Alert.alert(
                    t('vaultApprovals.approvalFailedTitle'),
                    e?.message ?? t('vaultApprovals.approvalFailedBody')
                );
            } finally {
                setApprovingOp(null);
            }
        },
        [forget],
    );

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('vaultApprovals.title')} />
            <ScrollView
                contentContainerStyle={styles.content}
                refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={p.green} />}
            >
                <Text style={styles.subtitle}>{t('vaultApprovals.subtitle')}</Text>

                {batchIds.map((batchId) => (
                    <Pressable
                        key={batchId}
                        style={[styles.card, styles.batchRow]}
                        onPress={() => router.push({ pathname: '/vault-approvals', params: { batch_id: batchId } })}
                    >
                        <RNView style={styles.cardIcon}>
                            <Ionicons name="list" size={16} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.batchRowText}>
                            <Text style={styles.cardTitle}>{t('vaultApprovals.batchWaitingTitle')}</Text>
                            <Text style={styles.label}>{t('vaultApprovals.batchWaitingHint')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.infoText} />
                    </Pressable>
                ))}

                {loading && pending.length === 0 ? (
                    <ActivityIndicator style={styles.spinner} color={p.green} />
                ) : pending.length === 0 && batchIds.length > 0 ? null : pending.length === 0 ? (
                    <RNView style={styles.emptyCard}>
                        <RNView style={styles.emptyIcon}>
                            <Ionicons name="checkmark-circle" size={30} color={p.green} />
                        </RNView>
                        <Text style={styles.emptyTitle}>{t('vaultApprovals.emptyTitle')}</Text>
                        <Text style={styles.emptyBody}>{t('vaultApprovals.emptyBody')}</Text>
                    </RNView>
                ) : (
                    pending.map((req) => (
                        <VaultApprovalCard
                            key={req.vault_op}
                            req={req}
                            check={vaultCheckFor(req, checks)}
                            provenance={provenance[req.vault_op]}
                            now={now}
                            highlighted={params.vault_op === req.vault_op}
                            busy={approvingOp === req.vault_op}
                            onDecline={() => {
                                decline(req.vault_op);
                                notify(t('appForm.sentAs.decline'));
                            }}
                            onApprove={() => void approve(req)}
                        />
                    ))
                )}
            </ScrollView>
        </RNView>
    );
}

