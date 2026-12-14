// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Access: everything that can currently act on the holder, in one place.
 *
 * This tab replaced a list of sessions. A session list is something you
 * consult, not something you land on, and the answer the holder actually wants
 * when they open the wallet is "what can reach me, and how do I stop it".
 *
 * The order is deliberate. Anything needing a decision comes first. Then the
 * standing access, two ways in to the same grants: connected accounts by
 * provider ("what have I connected at Google?"), and every app with what it
 * can use ("what can this assistant reach?"). Connected accounts come first,
 * since a credential handed to someone else is the one a holder can least
 * afford to lose track of. Sign-ins and history sit underneath, as references
 * rather than controls.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useFocusEffect } from '@react-navigation/native';
import { useRouter } from 'expo-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Pressable, ScrollView, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { sectionTitleStyle } from '@/components/section-title';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { listShareRequests } from '@/services/drive';
import { rebuildFromGrantsIndex, syncGrantsIndex } from '@/services/grants-index';
import { useAuthStore } from '@/stores/auth';
import { useCapabilitiesStore } from '@/stores/capabilities';
import { attributeLabel } from '@/services/attributes';
import { useAppMessagesStore, type WaitingAppMessage } from '@/stores/app-messages';
import { driveRouteFor } from '@/services/drive-files';
import { useCapabilityAsksStore } from '@/stores/capability-asks';
import { useGuardianRequestsStore, waitingCount } from '@/stores/guardian-requests';
import { useConsentStore } from '@/stores/consent';
import { useDriveNotificationsStore } from '@/stores/drive-notifications';
import { liveSignIns, usePendingSignInsStore } from '@/stores/pendingSignIns';
import { useProfileStore } from '@/stores/profile';
import { useServiceSessionsStore } from '@/stores/service-sessions';
import { useSessionsStore } from '@/stores/sessions';
import { useTrustedAppsStore } from '@/stores/trusted-apps';
import { useVaultApprovalsStore } from '@/stores/vaultApprovals';
import { AppRow, ProviderRow } from '@/components/AccessRows';
import { appTree, providerTree, withSignIns } from '@/utils/access-tree';
import { buildSessionRows, relativeWhen } from '@/utils/session-rows';
import { usePane } from '@/components/pane';
import { TabHeader } from '@/components/TabHeader';

/** How many rows a section shows before it defers to its own screen. */
const PREVIEW = 3;

export default function AccessScreen() {
    const { apps } = useTrustedAppsStore();
    const traces = useServiceSessionsStore((s) => s.traces);
    const sessions = useSessionsStore((s) => s.sessions);
    const records = useCapabilitiesStore((s) => s.records);
    const hydrateCapabilities = useCapabilitiesStore((s) => s.hydrate);
    const credentials = useAuthStore((s) => s.credentials);
    const recoveryPhraseSaved = useAuthStore((s) => s.recoveryPhraseSaved);
    const consentRecordCount = useConsentStore((s) => s.records.length);
    const pendingSignIns = usePendingSignInsStore((s) => s.pending);
    const pendingApprovals = useVaultApprovalsStore((s) => s.pending);
    const pendingBatches = useVaultApprovalsStore((s) => s.batchIds.length);
    const approvalsWaiting = pendingApprovals.length + pendingBatches;
    const refreshApprovals = useVaultApprovalsStore((s) => s.refresh);
    const asks = useCapabilityAsksStore((s) => s.asks);
    const refreshAsks = useCapabilityAsksStore((s) => s.refresh);
    const asksFailed = useCapabilityAsksStore((s) => s.loadFailed);
    const appMessages = useAppMessagesStore((s) => s.messages);
    const refreshAppMessages = useAppMessagesStore((s) => s.refresh);
    const openAppMessage = useAppMessagesStore((s) => s.open);
    const dismissAppMessage = useAppMessagesStore((s) => s.dismiss);
    // A Drive link opens the wallet's Drive screen; any other app's, its page.
    const openMessage = async (m: WaitingAppMessage) => {
        const route = await driveRouteFor(m.appHost, m.path, m.appId);
        if (!route) return openAppMessage(m);
        void dismissAppMessage(m.id);
        router.push(route);
    };
    // A list privasys.id could not give is said so, rather than looking like
    // nothing waiting. Try again may mint a token (one Face ID).
    const listsFailed = useAppMessagesStore((s) => s.loadFailed) || asksFailed;
    const [retrying, setRetrying] = useState(false);
    const retryLists = async () => {
        if (retrying) return;
        setRetrying(true);
        try {
            await refreshAppMessages({ interactive: true });
            await refreshAsks({ interactive: true });
            await rebuildFromGrantsIndex({ interactive: true });
        } finally {
            setRetrying(false);
        }
    };
    const guardianWaiting = useGuardianRequestsStore(waitingCount);
    const refreshGuardian = useGuardianRequestsStore((s) => s.refresh);
    const hasProfile = useProfileStore((s) => !!s.profile);
    const linked = useProfileStore((s) => s.profile?.linkedProviders);
    const insets = useSafeAreaInsets();
    const router = useRouter();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const { t } = useTranslation();
    const [now, setNow] = useState(() => Date.now());

    useEffect(() => {
        // Local rows first, then any this phone is missing from the services
        // the grants index names (a recovered or a second phone), then make
        // sure the index reflects what this phone now holds. Once per launch,
        // off the render path, and silent: it never asks for Face ID, and a
        // service that cannot be reached leaves the rows the phone already had.
        void hydrateCapabilities()
            .then(() => rebuildFromGrantsIndex())
            .then(() => syncGrantsIndex());
    }, [hydrateCapabilities]);

    // A minute is enough here. Nothing on this screen counts down; the tick
    // only moves "2 hours ago" along and retires an expired grant.
    useEffect(() => {
        const id = setInterval(() => setNow(Date.now()), 60_000);
        return () => clearInterval(id);
    }, []);

    // Keep the pending count live: approvals arrive by push and also expire on
    // their own, so neither event is something this screen would otherwise see.
    // Open access requests the same way: they also arrive by push and expire.
    // And recovery requests waiting on this holder as a guardian, read with the
    // canonical session only while it is still live, so this never prompts.
    useEffect(() => {
        void refreshApprovals();
        void refreshAsks();
        void refreshGuardian();
        void refreshAppMessages();
        const id = setInterval(() => {
            void refreshApprovals();
            void refreshAsks();
            void refreshGuardian();
            void refreshAppMessages();
        }, 20_000);
        return () => clearInterval(id);
    }, [refreshApprovals, refreshAsks, refreshGuardian, refreshAppMessages]);

    // Drive share requests, asked of the drive itself each time the tab comes
    // into view. Not on the 20-second timer above: reaching the drive means an
    // attestation and an RA-TLS round trip, where the IdP lists are one light
    // call. Once a minute at most is plenty between pushes, which file new
    // requests into the same store the moment they land.
    const drivePending = useDriveNotificationsStore((s) => s.pendingRequests().length);
    const lastDriveSync = useRef(0);
    const syncDriveRequests = useCallback(async () => {
        const at = Date.now();
        if (at - lastDriveSync.current < 60_000) return;
        lastDriveSync.current = at;
        const store = useDriveNotificationsStore.getState();
        await store.hydrate();
        try {
            // The holder only opened a tab: no Face ID, so only with Drive's key
            // already on this phone.
            const { tenantId, requests } = await listShareRequests({ interactive: false });
            useDriveNotificationsStore.getState().syncServer(tenantId, requests);
        } catch {
            // No drive on this wallet, or it could not be reached: whatever the
            // pushes filed still shows, and the requests screen says why.
        }
    }, []);
    useFocusEffect(
        useCallback(() => {
            void syncDriveRequests();
        }, [syncDriveRequests])
    );

    const nowSeconds = Math.floor(now / 1000);
    const sessionRows = useMemo(
        () => buildSessionRows(traces, apps, sessions, now),
        [traces, apps, sessions, now],
    );
    const providers = useMemo(() => withSignIns(providerTree(records), linked ?? []), [records, linked]);
    const grantApps = useMemo(() => appTree(records), [records]);

    // A wide window has Scan in its sidebar (components/WideFrame).
    const pane = usePane();

    return (
        <RNView style={styles.screen} testID="access-screen">
            <TabHeader title={t('tabs.access')} />

            <ScrollView
                style={styles.body}
                contentContainerStyle={[styles.bodyContent, { paddingBottom: insets.bottom + 110 }]}
                showsVerticalScrollIndicator={false}
            >
                {/* Anything wanting a decision, before anything to browse. */}
                {hasProfile && !recoveryPhraseSaved && (
                    <Pressable
                        style={styles.banner}
                        onPress={() => router.push('/account-recovery')}
                        accessibilityLabel={t('home.savePhraseTitle')}
                    >
                        <RNView style={[styles.bannerIcon, { backgroundColor: '#FDE68A' }]}>
                            <Ionicons name="key-outline" size={18} color="#B45309" />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>{t('home.savePhraseTitle')}</Text>
                            <Text style={styles.bannerMeta}>{t('home.savePhraseBody')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                    </Pressable>
                )}

                {/* Someone this holder protects is recovering their account.
                    Another person is waiting on this one, so it comes first. */}
                {guardianWaiting > 0 && (
                    <Pressable
                        style={styles.banner}
                        onPress={() => router.push('/account-recovery')}
                        accessibilityLabel={t('accountRecovery.dutyRecovery')}
                    >
                        <RNView style={styles.bannerIcon}>
                            <Ionicons name="people" size={18} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>{t('accountRecovery.dutyRecovery')}</Text>
                            <Text style={styles.bannerMeta}>{t('accountRecovery.sectionDutiesHint')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.infoText} />
                    </Pressable>
                )}

                {/* Sign-ins pushed to this phone and not finished: another
                    request may have opened over one, and this is the way back
                    to it rather than the notification. */}
                {liveSignIns(pendingSignIns, now).map((s) => (
                    <Pressable
                        key={s.id}
                        style={styles.banner}
                        onPress={() =>
                            router.push({ pathname: '/connect', params: { payload: s.payload, source: 'push', pending: s.id } })
                        }
                        accessibilityLabel={t('access.signInWaitingTitle', { app: s.appLabel })}
                        testID="access-sign-in-waiting"
                    >
                        <RNView style={styles.bannerIcon}>
                            <Ionicons name="log-in-outline" size={18} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>{t('access.signInWaitingTitle', { app: s.appLabel })}</Text>
                            <Text style={styles.bannerMeta}>{t('access.signInWaitingHint')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.infoText} />
                    </Pressable>
                ))}

                {approvalsWaiting > 0 && (
                    <Pressable
                        style={styles.banner}
                        onPress={() => router.push('/vault-approvals')}
                        accessibilityLabel={t('home.pendingVaultApprovals', {
                            count: approvalsWaiting,
                        })}
                    >
                        <RNView style={styles.bannerIcon}>
                            <Ionicons name="key" size={18} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>
                                {t('home.pendingApprovals', { count: approvalsWaiting })}
                            </Text>
                            <Text style={styles.bannerMeta}>{t('home.pendingApprovalsHint')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.infoText} />
                    </Pressable>
                )}

                {/* People asking to open something the holder shared through a
                    restricted Drive link. Listed from the drive's own record
                    as well as from pushes, so a request whose notification
                    was swiped away, failed to open or never came is still
                    here to answer, rather than gone with the notification. */}
                {drivePending > 0 && (
                    <Pressable
                        style={styles.banner}
                        onPress={() => router.push('/drive-requests')}
                        accessibilityLabel={`${t('driveRequests.title')} (${drivePending})`}
                    >
                        <RNView style={styles.bannerIcon}>
                            <Ionicons name="document-lock-outline" size={18} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>
                                {`${t('driveRequests.title')} (${drivePending})`}
                            </Text>
                            <Text style={styles.bannerMeta}>{t('driveRequests.awaiting')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.infoText} />
                    </Pressable>
                )}

                {listsFailed && (
                    <Pressable
                        style={styles.banner}
                        onPress={retryLists}
                        disabled={retrying}
                        accessibilityRole="button"
                        accessibilityLabel={`${t('access.listsFailedTitle')}. ${t('access.listsFailedRetry')}`}
                        testID="access-lists-failed"
                    >
                        <RNView style={styles.bannerIcon}>
                            <Ionicons name="cloud-offline-outline" size={18} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>{t('access.listsFailedTitle')}</Text>
                            <Text style={styles.bannerMeta}>
                                {retrying ? t('access.listsFailedChecking') : t('access.listsFailedRetry')}
                            </Text>
                        </RNView>
                        <Ionicons name="refresh" size={18} color={p.infoText} />
                    </Pressable>
                )}

                {/* Access requests still open. Listed from the IdP, so one whose
                    push was swiped away or never came can still be answered.
                    Tapping runs the same screen the push opens, which attests
                    the app before reading anything. */}
                {asks.map((ask) => (
                    <Pressable
                        key={ask.nonce}
                        style={styles.banner}
                        onPress={() =>
                            router.push({
                                pathname: '/capability-request',
                                params: { app_host: ask.app_host, nonce: ask.nonce },
                            })
                        }
                        accessibilityLabel={t('access.askTitle', { app: ask.app_name || ask.app_host })}
                    >
                        <RNView style={styles.bannerIcon}>
                            <Ionicons name="hand-left-outline" size={18} color={p.infoText} />
                        </RNView>
                        <RNView style={styles.bannerInfo}>
                            <Text style={styles.bannerTitle}>
                                {t('access.askTitle', { app: ask.app_name || ask.app_host })}
                            </Text>
                            <Text style={styles.bannerMeta}>{t('access.askHint')}</Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.infoText} />
                    </Pressable>
                ))}

                {/* Requests and invitations an app sent, listed from the IdP so a
                    swiped-away push still reaches the holder. The values shown
                    are what someone presented, under the wallet's own labels;
                    tapping opens the app on the host the platform verified. */}
                {/* Approvals first: an app is waiting on them now. */}
                {[...appMessages]
                    .sort((a, b) => Number(b.type === 'approval') - Number(a.type === 'approval'))
                    .map((m) => {
                    const app = m.appName || m.appSlug || m.appHost || t('access.messageSomeApp');
                    const isApproval = m.type === 'approval';
                    const title = isApproval
                        ? t('access.approvalTitle', { app })
                        : m.kind === 'invitation'
                          ? t('access.messageInvitation', { app })
                          : t('access.messageRequest', { app });
                    const presented = m.presented.map(([k, v]) => `${attributeLabel(k)}: ${v}`).join(' · ');
                    return (
                        <Pressable
                            key={m.id}
                            testID={`access-${m.type}`}
                            style={styles.banner}
                            onPress={() =>
                                isApproval
                                    ? router.push({ pathname: '/approval', params: { id: m.id } })
                                    : m.type === 'app-form'
                                      ? router.push({ pathname: '/app-form', params: { id: m.id } })
                                      : void openMessage(m)
                            }
                            accessibilityLabel={title}
                        >
                            <RNView style={styles.bannerIcon}>
                                <Ionicons
                                    name={
                                        isApproval
                                            ? 'finger-print-outline'
                                            : m.kind === 'invitation'
                                              ? 'mail-open-outline'
                                              : 'chatbox-ellipses-outline'
                                    }
                                    size={18}
                                    color={p.infoText}
                                />
                            </RNView>
                            <RNView style={styles.bannerInfo}>
                                <Text style={styles.bannerTitle}>{title}</Text>
                                {presented ? <Text style={styles.bannerMeta}>{presented}</Text> : null}
                                <Text style={styles.bannerMeta}>
                                    {isApproval
                                        ? m.approval?.title ?? t('access.formHint')
                                        : m.type === 'app-form'
                                        ? t('access.formHint')
                                        : m.link
                                          ? t('access.messageOpenHint', { app })
                                          : t('access.messageNoLinkHint', { app })}
                                </Text>
                            </RNView>
                            <Ionicons
                                name={isApproval || m.type === 'app-form' ? 'chevron-forward' : m.link ? 'open-outline' : 'close'}
                                size={18}
                                color={p.infoText}
                            />
                        </Pressable>
                    );
                })}

                {/* Connected accounts, one entry per provider: an account of
                    the holder's somewhere we do not control, and the sign-in
                    that imported their details from it. Only when there is
                    one: an empty section explaining a concept the holder has
                    not met is noise. */}
                {providers.length > 0 && (
                    <Section
                        title={t('access.accountsTitle')}
                        hint={t('access.providersHint')}
                        styles={styles}
                    >
                        <>
                            {providers.slice(0, PREVIEW).map((provider) => (
                                <ProviderRow
                                    key={provider.key}
                                    provider={provider}
                                    nowSeconds={nowSeconds}
                                    onPress={() =>
                                        router.push({ pathname: '/access-provider', params: { key: provider.key } })
                                    }
                                    styles={styles}
                                    p={p}
                                />
                            ))}
                            {providers.length > PREVIEW && (
                                <SeeAll
                                    label={t('access.seeAll')}
                                    onPress={() =>
                                        router.push({ pathname: '/access-list', params: { group: 'account' } })
                                    }
                                    styles={styles}
                                    p={p}
                                />
                            )}
                        </>
                    </Section>
                )}

                {/* Every app, and everything it can use: connected accounts
                    and the holder's own data alike. Same rule: shown once
                    something has access. */}
                {grantApps.length > 0 && (
                    <Section title={t('access.dataTitle')} hint={t('access.appsHint')} styles={styles}>
                        <>
                            {grantApps.slice(0, PREVIEW).map((app) => (
                                <AppRow
                                    key={app.appId}
                                    app={app}
                                    nowSeconds={nowSeconds}
                                    onPress={() =>
                                        router.push({ pathname: '/access-app', params: { appId: app.appId } })
                                    }
                                    styles={styles}
                                    p={p}
                                />
                            ))}
                            {grantApps.length > PREVIEW && (
                                <SeeAll
                                    label={t('access.seeAll')}
                                    onPress={() =>
                                        router.push({ pathname: '/access-list', params: { group: 'data' } })
                                    }
                                    styles={styles}
                                    p={p}
                                />
                            )}
                        </>
                    </Section>
                )}

                {/* Sessions: the three most recent, then the full list. This is
                    the fix for a box that grew to 33 rows and swallowed the
                    screen; nothing is hidden, it just is not all here. */}
                <Section
                    title={t('access.sessionsTitle')}
                    hint={t('access.sessionsHint')}
                    styles={styles}
                >
                    {sessionRows.length === 0 ? (
                        <Text style={styles.empty}>{t('home.noSessions')}</Text>
                    ) : (
                        <>
                            {sessionRows.slice(0, PREVIEW).map((row) => (
                                <Pressable
                                    key={row.key}
                                    style={styles.row}
                                    onPress={() =>
                                        router.push({
                                            pathname: '/service-detail',
                                            params: { serviceKey: row.key },
                                        })
                                    }
                                >
                                    <RNView style={styles.rowInfo}>
                                        <Text style={styles.rowTitle}>{row.name}</Text>
                                        <Text style={styles.rowMeta}>
                                            {relativeWhen(row.lastActiveMs, now, t)}
                                        </Text>
                                    </RNView>
                                    {row.session && <RNView style={styles.liveDot} />}
                                    <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                                </Pressable>
                            ))}
                            <SeeAll
                                label={t('access.seeAll')}
                                onPress={() => router.push('/sessions')}
                                styles={styles}
                                p={p}
                            />
                        </>
                    )}
                </Section>

                {/* References rather than controls. */}
                <Section title={t('access.recordTitle')} styles={styles}>
                    <Pressable style={styles.row} onPress={() => router.push('/credentials')}>
                        <RNView style={styles.rowInfo}>
                            <Text style={styles.rowTitle}>{t('access.credentials')}</Text>
                            <Text style={styles.rowMeta}>
                                {credentials.length > 0
                                    ? t('profile.registeredCredentialsCount', { count: credentials.length })
                                    : t('access.credentialsNone')}
                            </Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                    </Pressable>
                    <Pressable style={styles.row} testID="access-sharing-history" onPress={() => router.push('/consent-history')}>
                        <RNView style={styles.rowInfo}>
                            <Text style={styles.rowTitle}>{t('access.sharingHistory')}</Text>
                            <Text style={styles.rowMeta}>
                                {consentRecordCount === 0
                                    ? t('profile.noSharingEvents')
                                    : t('profile.eventCount', { count: consentRecordCount })}
                            </Text>
                        </RNView>
                        <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                    </Pressable>
                </Section>
            </ScrollView>

            {/* Scanning is how a service gets access, so it belongs here. */}
            {!pane && (
            <Pressable
                style={styles.scanFab}
                onPress={() => router.push('/scan')}
                accessibilityLabel={t('home.scanQrCode')}
            >
                <Ionicons name="qr-code-outline" size={26} color="#FFFFFF" />
            </Pressable>
            )}
        </RNView>
    );
}

function Section({
    title,
    hint,
    styles,
    children,
}: {
    title: string;
    hint?: string;
    styles: ReturnType<typeof makeStyles>;
    children: React.ReactNode;
}) {
    return (
        <RNView style={styles.section}>
            <Text style={styles.sectionTitle}>{title}</Text>
            {!!hint && <Text style={styles.sectionHint}>{hint}</Text>}
            <RNView style={styles.card}>{children}</RNView>
        </RNView>
    );
}

function SeeAll({
    label,
    onPress,
    styles,
    p,
}: {
    label: string;
    onPress: () => void;
    styles: ReturnType<typeof makeStyles>;
    p: Palette;
}) {
    return (
        <Pressable style={styles.seeAll} onPress={onPress}>
            <Text style={styles.seeAllText}>{label}</Text>
            <Ionicons name="chevron-forward" size={16} color={p.blue} />
        </Pressable>
    );
}



const makeStyles = (p: Palette) => StyleSheet.create({
    screen: { flex: 1, backgroundColor: p.screenBg },
    header: {
        backgroundColor: p.green,
        paddingHorizontal: 24,
        paddingBottom: 24,
        borderBottomLeftRadius: 28,
        borderBottomRightRadius: 28,
    },
    // The same header as Profile and Settings: the tab's name, nothing else.
    headerTitle: {
        fontSize: 28,
        fontWeight: '700',
        color: '#FFFFFF',
        letterSpacing: -0.5,
    },
    body: { flex: 1 },
    bodyContent: { paddingHorizontal: 20, paddingTop: 16 },
    banner: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 12,
        marginBottom: 16,
        backgroundColor: 'rgba(52, 232, 158, 0.12)',
        borderRadius: 14,
        paddingHorizontal: 14,
        paddingVertical: 14,
    },
    bannerIcon: {
        width: 36,
        height: 36,
        borderRadius: 18,
        backgroundColor: 'rgba(52, 232, 158, 0.22)',
        alignItems: 'center',
        justifyContent: 'center',
    },
    bannerInfo: { flex: 1 },
    bannerTitle: { fontSize: 15, fontWeight: '700', color: p.textPrimary },
    bannerMeta: { fontSize: 12, color: p.infoText, marginTop: 2 },
    section: { marginBottom: 20 },
    sectionTitle: { ...sectionTitleStyle(p), marginBottom: 4 },
    sectionHint: { fontSize: 13, color: p.textMuted, lineHeight: 18, marginBottom: 10 },
    card: { backgroundColor: p.card, borderRadius: 14, overflow: 'hidden' },
    row: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 10,
        paddingHorizontal: 16,
        paddingVertical: 14,
        borderBottomWidth: StyleSheet.hairlineWidth,
        borderBottomColor: p.border,
    },
    rowInfo: { flex: 1, gap: 2 },
    rowTitle: { fontSize: 15, fontWeight: '600', color: p.textPrimary },
    rowEnded: { color: p.textMuted },
    rowEndedNote: { fontSize: 12, color: p.textMuted },
    rowMeta: { fontSize: 13, color: p.textSecondary },
    liveDot: { width: 8, height: 8, borderRadius: 4, backgroundColor: p.green },
    empty: { fontSize: 13, color: p.textMuted, paddingHorizontal: 16, paddingVertical: 16 },
    seeAll: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 4,
        paddingVertical: 13,
    },
    seeAllText: { fontSize: 14, fontWeight: '600', color: p.blue },
    scanFab: {
        position: 'absolute',
        right: 24,
        bottom: 24,
        width: 60,
        height: 60,
        borderRadius: 30,
        backgroundColor: p.action,
        alignItems: 'center',
        justifyContent: 'center',
        shadowColor: p.blue,
        shadowOffset: { width: 0, height: 6 },
        shadowOpacity: 0.4,
        shadowRadius: 12,
        elevation: 8,
    },
});
