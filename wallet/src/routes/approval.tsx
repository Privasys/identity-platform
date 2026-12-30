// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An app asking the holder to approve one act (services/approval). The
 * wallet owns the whole screen: the app's verified name and host, its title
 * and labelled lines as plain text, the assurance asked for, the time left,
 * and two answers the wallet labels itself.
 *
 * Nothing can be answered until the wallet has established, without trusting
 * the platform, that the app itself sent it (services/approval-answer, the
 * same check as forms). Answering asks for a fresh biometric, then the
 * passkey; the token goes to the app over RA-TLS. Until the check passes the
 * approval's own words are not shown at all: they are unconfirmed text.
 *
 * An approval that fails the check says why and shows nothing of itself. If
 * the app is not waiting on it, or the host is not the app's, it is removed at
 * once; if the app could not be reached or verified it stays, to try again.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useLocalSearchParams, useRouter } from 'expo-router';
import { useEffect, useMemo, useState } from 'react';
import { ActivityIndicator, Modal, Pressable, ScrollView, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { AttestationView } from '@/components/AttestationView';
import { SubPageHeader } from '@/components/SubPageHeader';
import { taskStyles } from '@/components/task-styles';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { useAnswerable } from '@/hooks/useAnswerable';
import { useLeaveWhenShown } from '@/hooks/useLeaveWhenShown';
import { removedWhenRefused } from '@/services/app-form-answer';
import type { Decision } from '@/services/approval';
import { answerApproval, confirmApprovalSource } from '@/services/approval-answer';
import { notify } from '@/stores/notice';

function useSecondsLeft(expiresAt?: number): number | undefined {
    const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
    useEffect(() => {
        if (!expiresAt) return;
        const timer = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
        return () => clearInterval(timer);
    }, [expiresAt]);
    return expiresAt ? Math.max(0, expiresAt - now) : undefined;
}

/** Keyed by the message: a link can deliver another one to a screen already open. */
export default function ApprovalScreen() {
    const { id } = useLocalSearchParams<{ id?: string }>();
    return <Approval key={String(id ?? '')} id={id} />;
}

function Approval({ id }: { id: string | undefined }) {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const insets = useSafeAreaInsets();
    const router = useRouter();
    const [reviewing, setReviewing] = useState(false);
    const { message, item: approval, app, phase, source, missing, looking, retry, remove, answer } = useAnswerable({
        id,
        item: (m) => m.approval,
        confirm: (a, from) => confirmApprovalSource({ approval: a, ...from }),
        unnamed: t('access.messageSomeApp'),
    });
    const left = useSecondsLeft(message?.expiresAt);
    const expired = left === 0;

    const leave = () => (router.canGoBack() ? router.back() : router.replace('/access'));
    const leaveWhenShown = useLeaveWhenShown(leave);

    const choose = async (decision: Decision) => {
        const sent = await answer(decision, (a, from, messageId) =>
            answerApproval({
                messageId,
                approval: a,
                source: from,
                decision,
                prompt: t(`approval.prompt.${decision}`, { app }),
                cancel: t('common.cancel'),
            }),
        );
        if (!sent) return;
        notify(t(`approval.done.${decision}`, { app }), approval?.title);
        leaveWhenShown();
    };

    const supported = approval?.assurance === 'device';

    const body = (() => {
        // Before the message: a refused approval may already have been removed.
        if (phase.kind === 'refused') {
            const removed = removedWhenRefused(phase.reason);
            const closed = phase.reason === 'not-confirmed';
            return (
                <>
                    <Text style={styles.fromText}>{t('appForm.from', { app: phase.app })}</Text>
                    <RNView style={styles.refused} testID="approval-refused">
                        <Ionicons
                            name={closed ? 'checkmark-circle-outline' : 'warning-outline'}
                            size={32}
                            color={closed ? p.textSecondary : p.danger}
                        />
                        <Text style={closed ? styles.closed : styles.error}>
                            {closed ? t('appForm.closed') : t(`appForm.refused.${phase.reason}`, { app: phase.app })}
                        </Text>
                    </RNView>
                    {removed ? (
                        <Pressable style={styles.doneButton} onPress={leave} accessibilityRole="button">
                            <Text style={styles.doneButtonText}>{t('common.done')}</Text>
                        </Pressable>
                    ) : (
                        <RNView style={styles.actions}>
                            <Pressable
                                style={styles.declineButton}
                                onPress={() => {
                                    remove();
                                    leave();
                                }}
                                accessibilityRole="button"
                            >
                                <Text style={styles.declineButtonText}>{t('common.remove')}</Text>
                            </Pressable>
                            <Pressable
                                style={styles.retryButton}
                                onPress={retry}
                                accessibilityRole="button"
                            >
                                <Text style={styles.doneButtonText}>{t('common.retry')}</Text>
                            </Pressable>
                        </RNView>
                    )}
                </>
            );
        }
        if (!message) {
            return missing ? (
                <Text style={styles.note}>{t('appForm.gone')}</Text>
            ) : (
                <ActivityIndicator style={styles.spinner} color={p.textSecondary} />
            );
        }
        if (!approval && looking) return <ActivityIndicator style={styles.spinner} color={p.textSecondary} />;
        if (!approval) {
            // Nothing this phone can show, in the pushed copy or the listed
            // one: it can never be answered here, so the holder can take it
            // off Access, and off privasys.id.
            return (
                <>
                    <Text style={styles.note}>{t('appForm.unreadable', { app })}</Text>
                    <Pressable
                        style={styles.declineButton}
                        onPress={() => {
                            remove();
                            leave();
                        }}
                        accessibilityRole="button"
                        testID="approval-unreadable-remove"
                    >
                        <Text style={styles.declineButtonText}>{t('common.remove')}</Text>
                    </Pressable>
                </>
            );
        }
        return (
            <>
                <RNView style={styles.from}>
                    <Text style={styles.fromText}>{t('appForm.from', { app })}</Text>
                    {phase.kind === 'checking' ? (
                        <RNView style={styles.hostRow}>
                            <ActivityIndicator size="small" color={p.textSecondary} />
                            <Text style={styles.hostMuted}>{t('appForm.checking')}</Text>
                        </RNView>
                    ) : source ? (
                        <Pressable
                            style={styles.hostRow}
                            testID="approval-verified-host"
                            onPress={() => setReviewing(true)}
                            accessibilityRole="button"
                            accessibilityLabel={t('appForm.reviewAttestation', { host: source.host })}
                        >
                            <Ionicons name="shield-checkmark" size={16} color={p.green} />
                            <Text style={styles.hostMuted}>{source.host}</Text>
                            <Ionicons name="chevron-forward" size={14} color={p.textSecondary} />
                        </Pressable>
                    ) : null}
                </RNView>

                {source ? (
                    <RNView style={[styles.card, expired && styles.cardDimmed]}>
                        <Text style={styles.title}>{approval.title}</Text>
                        {approval.lines.length > 0 ? (
                            <RNView style={styles.lines}>
                                {approval.lines.map((l, i) => (
                                    <RNView key={i} style={styles.line}>
                                        <Text style={styles.lineLabel}>{l.label}</Text>
                                        <Text style={styles.lineValue}>{l.value}</Text>
                                    </RNView>
                                ))}
                            </RNView>
                        ) : null}
                        <RNView style={styles.divider} />
                        <RNView style={styles.metaRow}>
                            <Ionicons
                                name={approval.assurance === 'gov-presence' ? 'scan-outline' : 'finger-print-outline'}
                                size={16}
                                color={p.textSecondary}
                            />
                            <Text style={styles.meta}>{t(`approval.assurance.${approval.assurance}`)}</Text>
                        </RNView>
                        {left !== undefined ? (
                            <RNView style={styles.metaRow}>
                                <Ionicons name="time-outline" size={16} color={expired ? p.danger : p.textSecondary} />
                                <Text style={[styles.meta, expired && { color: p.danger }]}>
                                    {expired
                                        ? t('approval.expired', { app })
                                        : t('approval.timeLeft', {
                                              time: `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`,
                                          })}
                                </Text>
                            </RNView>
                        ) : null}
                    </RNView>
                ) : null}

                {phase.kind === 'failed' ? (
                    <>
                        <Text style={styles.error}>{t(`appForm.failed.${phase.reason}`, { app })}</Text>
                        {phase.detail && phase.detail !== phase.reason ? (
                            <Text style={styles.note} selectable testID="answer-failed-detail">
                                {phase.detail}
                            </Text>
                        ) : null}
                    </>
                ) : null}
                {source && !supported ? <Text style={styles.error}>{t('approval.unsupported')}</Text> : null}

                {source && supported && !expired ? (
                    <>
                        <RNView style={styles.actions}>
                            {(['decline', 'approve'] as Decision[]).map((d) => {
                                const declining = d === 'decline';
                                const busy = phase.kind === 'busy' && phase.action === d;
                                return (
                                    <Pressable
                                        key={d}
                                        disabled={phase.kind === 'busy'}
                                        onPress={() => void choose(d)}
                                        style={[
                                            declining ? styles.declineButton : styles.affirmButton,
                                            phase.kind === 'busy' && !busy && styles.buttonIdle,
                                        ]}
                                        accessibilityRole="button"
                                    >
                                        {busy ? (
                                            <ActivityIndicator color={declining ? p.textPrimary : p.onGreen} />
                                        ) : (
                                            <Text style={declining ? styles.declineButtonText : styles.affirmButtonText}>
                                                {t(`appForm.action.${d}`)}
                                            </Text>
                                        )}
                                    </Pressable>
                                );
                            })}
                        </RNView>
                        <Text style={styles.note}>{t('appForm.signNote', { app })}</Text>
                    </>
                ) : null}
            </>
        );
    })();

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('approval.title')} />
            <ScrollView contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 32 }]}>
                {body}
                {phase.kind !== 'refused' && (missing || expired) ? (
                    <Pressable style={styles.doneButton} onPress={leave} accessibilityRole="button">
                        <Text style={styles.doneButtonText}>{t('common.done')}</Text>
                    </Pressable>
                ) : null}
            </ScrollView>

            {source ? (
                <Modal visible={reviewing} animationType="slide" onRequestClose={() => setReviewing(false)}>
                    <AttestationView
                        attestation={source.attestation}
                        rpId={source.host}
                        displayName={message?.appName}
                        isChanged={false}
                        verificationLevel="fresh-as-verified"
                        verification={{ status: 'verified', mode: source.mode, challenged: source.challenged }}
                        reviewOnly
                        onApprove={() => setReviewing(false)}
                        onReject={() => setReviewing(false)}
                    />
                </Modal>
            ) : null}
        </RNView>
    );
}

const makeStyles = (p: Palette) => ({
    ...taskStyles(p),
    ...StyleSheet.create({
        hostMuted: { fontSize: 13, color: p.textSecondary, flexShrink: 1 },
    }),
});
