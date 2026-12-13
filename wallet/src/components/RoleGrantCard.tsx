// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One pending role grant: the app, the person, and what they will be able to
 * do, with Decline and Approve.
 *
 * The person is shown by name AND by their account id, its first and last 8
 * characters ("Alice Example · 1a2b3c4d…9f8e7d6c"): a name is chosen by its
 * owner, two people can choose the same one, and an account id can be chosen
 * too. The name is in the digest the approval signs and the full id is in the
 * challenge, and both must be on screen for that to protect anything. A name
 * with hidden characters is shown with them written out, and a grant whose
 * person could be taken for another waiting grant's is warned about.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { ActivityIndicator, Pressable, View as RNView } from 'react-native';

import { taskStyles } from '@/components/task-styles';
import { Text, usePalette } from '@/components/Themed';
import { vaultApprovalStyles } from '@/components/vault-approval-styles';
import { personLine, shownName, type RoleGrantItem } from '@/services/role-grant';

export function RoleGrantCard({
    item,
    now,
    highlighted,
    busy,
    lookalike,
    onDecline,
    onApprove,
}: {
    item: RoleGrantItem;
    /** Another waiting grant names a different person who could be taken for this one. */
    lookalike?: boolean;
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
    const secs = Math.max(0, Math.round(item.expires_at - now / 1000));
    const remaining = secs <= 0
        ? t('vaultApprovals.expired')
        : secs >= 60
            ? t('vaultApprovals.expiresInMinutes', { minutes: Math.floor(secs / 60), seconds: secs % 60 })
            : t('vaultApprovals.expiresInSeconds', { count: secs });
    const urgent = secs < 60;
    const live = !busy && secs > 0;
    return (
        <RNView style={[styles.card, highlighted && styles.cardHighlighted]} testID="role-grant-card">
            <RNView style={styles.cardHeader}>
                <RNView style={styles.cardTitleWrap}>
                    <RNView style={styles.cardIcon}>
                        <Ionicons name="key" size={16} color={p.infoText} />
                    </RNView>
                    <Text style={styles.cardTitle}>{t('roleGrants.cardTitle')}</Text>
                </RNView>
                <RNView style={[styles.ttlPill, urgent && styles.ttlPillUrgent]}>
                    <Ionicons name="time-outline" size={12} color={urgent ? p.warnText : p.infoText} />
                    <Text style={[styles.ttlText, urgent && styles.ttlTextUrgent]}>{remaining}</Text>
                </RNView>
            </RNView>

            <Text style={styles.subject}>{shownName(item.app_name)}</Text>

            <RNView style={styles.summaryBox}>
                <Text style={styles.summaryLabel}>{t('roleGrants.person')}</Text>
                <Text style={styles.summaryText} testID="role-grant-person">{personLine(item)}</Text>
                <Text style={styles.summaryText}>{t('roleGrants.sentence')}</Text>
            </RNView>
            {lookalike ? (
                <RNView style={styles.warnBox} testID="role-grant-lookalike">
                    <Text style={styles.warnText}>{t('roleGrants.lookalike')}</Text>
                </RNView>
            ) : null}

            <Text style={styles.plain}>{t('roleGrants.explain')}</Text>

            <RNView style={[task.actions, styles.cardActions]}>
                <Pressable
                    style={[task.declineButton, !live && task.buttonIdle]}
                    disabled={!live}
                    onPress={onDecline}
                >
                    <Text style={task.declineButtonText}>{t('roleGrants.decline')}</Text>
                </Pressable>
                <Pressable
                    style={[task.affirmButton, styles.affirmRow, !live && task.buttonIdle]}
                    disabled={!live}
                    onPress={onApprove}
                >
                    {busy ? <ActivityIndicator color={p.onGreen} /> : null}
                    <Text style={task.affirmButtonText}>{t('attestation.approve')}</Text>
                </Pressable>
            </RNView>
        </RNView>
    );
}
