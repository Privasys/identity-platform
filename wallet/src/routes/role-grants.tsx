// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Access approvals: the role grants waiting on this holder's card
 * (services/role-grant).
 *
 * Opening the screen opens a session as the account that grants, the platform
 * identity, with one Face ID, and lists what waits on it. The main account is
 * asked too when its session is already open, at no extra prompt. Each answer,
 * Approve or Decline, is signed with that account's passkey.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useLocalSearchParams } from 'expo-router';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ActivityIndicator, Pressable, RefreshControl, ScrollView, View as RNView } from 'react-native';

import { RoleGrantCard } from '@/components/RoleGrantCard';
import { SubPageHeader } from '@/components/SubPageHeader';
import { taskStyles } from '@/components/task-styles';
import { Text, usePalette } from '@/components/Themed';
import { vaultApprovalStyles } from '@/components/vault-approval-styles';
import { freshBiometric } from '@/services/biometrics';
import { isApprovalCancelled } from '@/services/holder';
import { platformSession } from '@/services/platform-token';
import {
    answerRoleGrant,
    lookalikeGrants,
    listRoleGrants,
    refusalKey,
    ROLE_GRANTS_ROUTE,
    RoleGrantRefused,
    showable,
    type RoleGrantDecision,
    type RoleGrantItem,
} from '@/services/role-grant';
import { useAuthStore } from '@/stores/auth';
import { notify } from '@/stores/notice';
import { useActiveRoute } from '@/utils/active-route';

/** A grant, with the session of the account it waits on. */
interface Waiting {
    item: RoleGrantItem;
    session: string;
}

type Load = { kind: 'opening' } | { kind: 'open' } | { kind: 'failed' };

/** The main account's session when it is already open: no prompt for it. */
function openMainSession(): string | null {
    const a = useAuthStore.getState().privasysId;
    return a?.sessionToken && Date.now() < a.sessionExpiresAt ? a.sessionToken : null;
}

export default function RoleGrantsScreen() {
    useActiveRoute(ROLE_GRANTS_ROUTE);
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => vaultApprovalStyles(p), [p]);
    const task = useMemo(() => taskStyles(p), [p]);
    const params = useLocalSearchParams<{ grant?: string }>();
    const [load, setLoad] = useState<Load>({ kind: 'opening' });
    const [waiting, setWaiting] = useState<Waiting[]>([]);
    const lookalikes = useMemo(() => lookalikeGrants(waiting.map((w) => w.item)), [waiting]);
    const [sessions, setSessions] = useState<string[]>([]);
    const [busy, setBusy] = useState<string | null>(null);
    const [refreshing, setRefreshing] = useState(false);
    const [now, setNow] = useState(Date.now());

    useEffect(() => {
        const timer = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(timer);
    }, []);

    const list = useCallback(async (from: string[]) => {
        const found = new Map<string, Waiting>();
        for (const session of from) {
            for (const item of await listRoleGrants(session)) {
                // Not a card this wallet can show honestly: left unanswered.
                if (!showable(item)) {
                    console.warn(`[role-grants] ${item.id.slice(0, 8)} is not a card this wallet shows`);
                    continue;
                }
                if (!found.has(item.id)) found.set(item.id, { item, session });
            }
        }
        setWaiting([...found.values()].sort((a, b) => a.item.expires_at - b.item.expires_at));
    }, []);

    const open = useCallback(async () => {
        setLoad({ kind: 'opening' });
        try {
            const platform = await platformSession();
            const main = openMainSession();
            const from = [platform.sessionToken, ...(main && main !== platform.sessionToken ? [main] : [])];
            setSessions(from);
            await list(from);
            setLoad({ kind: 'open' });
        } catch (e) {
            console.warn('[role-grants] could not open:', e instanceof Error ? e.message : e);
            setLoad({ kind: 'failed' });
        }
    }, [list]);

    useEffect(() => {
        void open();
    }, [open]);

    const onRefresh = useCallback(async () => {
        setRefreshing(true);
        try {
            await list(sessions);
        } catch {
            // Kept as shown; a pull again, or reopening the screen, retries.
        }
        setRefreshing(false);
    }, [list, sessions]);

    const answer = useCallback(async (w: Waiting, decision: RoleGrantDecision) => {
        // One fresh biometric for the answer: on iOS the signature rides it, on
        // Android the strong signing key needs it (as for the vault approvals).
        const ok = await freshBiometric(t('roleGrants.biometricPrompt'), t('common.cancel'));
        if (!ok) return;
        setBusy(w.item.id);
        try {
            const status = await answerRoleGrant(w.session, w.item, decision);
            notify(
                status === 'granted'
                    ? t('roleGrants.granted', { person: w.item.grantee_name, app: w.item.app_name })
                    : t('roleGrants.declined'),
            );
            setWaiting((all) => all.filter((x) => x.item.id !== w.item.id));
        } catch (e) {
            if (isApprovalCancelled(e)) return;
            console.warn('[role-grants] answer failed:', e instanceof Error ? e.message : e);
            notify(t(refusalKey(e)));
            if (e instanceof RoleGrantRefused && e.reason !== 'other') {
                setWaiting((all) => all.filter((x) => x.item.id !== w.item.id));
            }
        } finally {
            setBusy(null);
        }
    }, [t]);

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('roleGrants.title')} />
            <ScrollView
                contentContainerStyle={styles.content}
                refreshControl={
                    load.kind === 'open'
                        ? <RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={p.green} />
                        : undefined
                }
            >
                <Text style={styles.subtitle}>{t('roleGrants.subtitle')}</Text>

                {load.kind === 'opening' ? (
                    <ActivityIndicator style={styles.spinner} color={p.green} />
                ) : load.kind === 'failed' ? (
                    <RNView style={styles.emptyCard}>
                        <Text style={styles.emptyTitle}>{t('roleGrants.openFailed')}</Text>
                        <Pressable style={task.affirmButton} onPress={() => void open()}>
                            <Text style={task.affirmButtonText}>{t('common.retry')}</Text>
                        </Pressable>
                    </RNView>
                ) : waiting.length === 0 ? (
                    <RNView style={styles.emptyCard}>
                        <RNView style={styles.emptyIcon}>
                            <Ionicons name="checkmark-circle" size={30} color={p.green} />
                        </RNView>
                        <Text style={styles.emptyTitle}>{t('roleGrants.emptyTitle')}</Text>
                        <Text style={styles.emptyBody}>{t('roleGrants.emptyBody')}</Text>
                    </RNView>
                ) : (
                    waiting.map((w) => (
                        <RoleGrantCard
                            key={w.item.id}
                            item={w.item}
                            lookalike={lookalikes.has(w.item.id)}
                            now={now}
                            highlighted={params.grant === w.item.id}
                            busy={busy === w.item.id}
                            onDecline={() => void answer(w, 'decline')}
                            onApprove={() => void answer(w, 'approve')}
                        />
                    ))
                )}
            </ScrollView>
        </RNView>
    );
}
