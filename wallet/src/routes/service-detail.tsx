// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Service Details — one page per APP (serviceKey = OIDC client id / enclave
 * host), not per shared FIDO2 rpId. Shows the app's live sealed session, the
 * most recent enclave attestation, and the full session trail: every ceremony
 * the user authenticated in, with the attributes requested, what was consented
 * and the values as shared at that moment, and the datetimes.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useRouter, useLocalSearchParams } from 'expo-router';
import { useEffect, useMemo, useState } from 'react';
import { ActivityIndicator, StyleSheet, Pressable, Alert, Linking, ScrollView, Switch, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { Text, usePalette, type Palette } from '@/components/Themed';
import {
    attributeLabel,
    ATTRIBUTE_MAP,
    certifiedFieldFor,
    getProfileValue,
    revealsUnderlyingValue
} from '@/services/attributes';
import * as fido2 from '@/services/fido2';
import {
    fetchRunningAppReleases,
    type OsRelease,
    type WorkloadRelease
} from '@/services/release-provenance';
import { listMySessions, revokeSession } from '@/services/sessions-api';
import { setAppMuted } from '@/services/notify-mutes';
import { revokeSpendConsent } from '@/services/spend-api';
import { removeAppAtIdp } from '@/services/apps';
import { useAuthStore } from '@/stores/auth';
import { useConsentStore } from '@/stores/consent';
import { useNotifyMutesStore } from '@/stores/notify-mutes';
import { useProfileStore, type UserProfile } from '@/stores/profile';
import {
    IDENTITY_LABEL_KEYS,
    KIND_LABEL_KEYS,
    serviceHosts,
    type SessionTrace,
    useServiceSessionsStore
} from '@/stores/service-sessions';
import { useSessionsStore } from '@/stores/sessions';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useTrustedAppsStore } from '@/stores/trusted-apps';
import { useBandless } from '@/components/pane';
import { SubPageHeader } from '@/components/SubPageHeader';
import { onOtherPlatform } from '@/services/platforms';

function appName(rpId: string): string {
    const dot = rpId.indexOf('.');
    return dot > 0 ? rpId.substring(0, dot) : rpId;
}

/**
 * Short "when" for a trail row. Rendered from the locale pack's own pattern
 * rather than `toLocaleDateString`, which follows the DEVICE language and
 * would print English months under translated copy.
 */
function formatWhen(ms: number, t: TFunction): string {
    return t('serviceDetail.shortWhen', { when: new Date(ms) });
}

function shortHex(v: string | undefined, t: TFunction): string {
    if (!v) return t('common.none');
    return v.length > 20 ? `${v.slice(0, 10)}…${v.slice(-6)}` : v;
}

/**
 * What to show the holder for one shared attribute.
 *
 * A government-backed disclosure is not automatically a private one. Asking for
 * `age_over_18` proves an answer and keeps the date of birth in the wallet;
 * asking for `birthdate_id` shares the date itself, signed. Telling the holder
 * "raw value not shared" in the second case is simply untrue, and it is untrue
 * in the direction that matters — it understates what they just gave away.
 *
 * The value shown for a revealing disclosure is the wallet's OWN copy of the
 * certified field, never the credential: a stored token is a bearer secret and
 * has no business in a history screen.
 */
function sharedValueText(
    s: { key: string; value?: string; gov?: boolean },
    profile: UserProfile | null,
    t: TFunction
): string {
    if (!s.gov) return s.value ?? t('common.notRecorded');
    if (!revealsUnderlyingValue(s.key)) return t('serviceDetail.verifiedProofOnly');
    const own = profile ? getProfileValue(profile, certifiedFieldFor(s.key)) : undefined;
    return own ? t('serviceDetail.verifiedValue', { value: own }) : t('serviceDetail.verifiedShared');
}

/** Keyed by the service: a link can deliver another one to a screen already open. */
export default function ServiceDetailScreen() {
    // `serviceKey` is the app identity; `rpId` kept for legacy deep links.
    const params = useLocalSearchParams<{ serviceKey?: string; rpId?: string }>();
    const serviceKey = params.serviceKey || params.rpId || '';
    return <ServiceDetail key={serviceKey} serviceKey={serviceKey} />;
}

function ServiceDetail({ serviceKey }: { serviceKey: string }) {
    const router = useRouter();
    const { t } = useTranslation();
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const bandless = useBandless();
    const styles = useMemo(() => makeStyles(p), [p]);

    const { apps, remove: removeTrustedApp } = useTrustedAppsStore();
    const { removeCredential, credentials } = useAuthStore();
    const sessions = useSessionsStore((s) => s.sessions);
    const removeRelaySession = useSessionsStore((s) => s.remove);
    const allTraces = useServiceSessionsStore((s) => s.traces);
    const removeService = useServiceSessionsStore((s) => s.removeService);

    const traces = useMemo(
        () => allTraces.filter((t) => t.serviceKey === serviceKey),
        [allTraces, serviceKey]
    );
    const latest: SessionTrace | undefined = traces[0];
    const hosts = useMemo(() => {
        const h = serviceHosts(traces);
        if (serviceKey) h.add(serviceKey);
        return h;
    }, [traces, serviceKey]);

    // Legacy trusted-app row backing this card (attestation continuity), and
    // the credential used by this app's ceremonies.
    const app = apps.find((a) => hosts.has(a.rpId));
    const credential = credentials.find((c) =>
        latest ? c.rpId === latest.rpId : c.rpId === serviceKey
    );
    const session = sessions.find((s) => hosts.has(s.rpId) && s.expiresAt > Date.now());

    // Latest attestation snapshot: prefer the trace trail, fall back to the
    // legacy trusted-app row for pre-trail installs.
    const latestAtt = traces.find((t) => t.attestations?.length)?.attestations?.[0];
    const teeType = latestAtt?.teeType ?? app?.teeType ?? 'none';

    // "What have I shared with this app" at a glance: the latest ceremony
    // that shared anything. Pre-trace installs fall back to the consent
    // records (keyed per client, like serviceKey) with live profile values.
    const records = useConsentStore((s) => s.records);
    const profile = useProfileStore((s) => s.profile);
    const lastSharedTrace = traces.find((t) => (t.sharedAttributes?.length ?? 0) > 0);
    const legacyShared = !lastSharedTrace
        ? records.find(
              (r) =>
                  r.approvedAttributes.length > 0 &&
                  (r.rpId === serviceKey ||
                      r.origin === serviceKey ||
                      (app && (r.origin === app.rpId || r.appName === app.appName)))
          )
        : undefined;

    const name = latest?.displayName ?? app?.appName ?? appName(serviceKey);
    const primaryHost = latest?.appHost ?? latest?.rpId ?? app?.rpId ?? serviceKey;
    // A service on another platform than the default one (a test platform)
    // says so: two services can carry the same name on each.
    const [otherPlatform, setOtherPlatform] = useState(false);
    useEffect(() => {
        let live = true;
        void onOtherPlatform(primaryHost).then((other) => {
            if (live) setOtherPlatform(other);
        });
        return () => {
            live = false;
        };
    }, [primaryHost]);

    const [removing, setRemoving] = useState(false);
    const [signingOut, setSigningOut] = useState(false);
    const [stoppingSpend, setStoppingSpend] = useState(false);
    const [expandedId, setExpandedId] = useState<string | null>(null);

    // Release provenance for the RUNNING app (its live /attest carries os_release
    // + workload_release with server-computed digest/measurement match), so the
    // user can see which published build this app is running and open the code.
    const runningAppId = latestAtt?.appId;

    // Whether this app's notifications reach the holder. Keyed by the same
    // attested app id privasys.id receives with each notification.
    const [savingMute, setSavingMute] = useState(false);
    const muted = useNotifyMutesStore((s) =>
        runningAppId ? s.muted.includes(runningAppId.toLowerCase()) : false,
    );
    useEffect(() => {
        void useNotifyMutesStore.getState().hydrate();
    }, []);
    const [releases, setReleases] = useState<{
        os?: OsRelease;
        workload?: WorkloadRelease;
    } | null>(null);
    useEffect(() => {
        if (!runningAppId) {
            setReleases(null);
            return;
        }
        let cancelled = false;
        void fetchRunningAppReleases(runningAppId, primaryHost).then((r) => {
            if (!cancelled && r) setReleases({ os: r.os_release, workload: r.workload_release });
        });
        return () => {
            cancelled = true;
        };
    }, [runningAppId, primaryHost]);

    // Server-side sign-out: revoke every IdP session issued to THIS app
    // (client_id-keyed rows), so its tokens stop working immediately — the
    // "lost a browser" case. Authenticates with the same credential this
    // app's ceremonies used, so the sessions listed/revoked are guaranteed to
    // belong to the identity that actually signed in here. Only offered when
    // both the client identity and the credential are known.
    const clientId = latest?.clientId;
    const handleServerSignOut = () => {
        if (!clientId || !credential) return;
        Alert.alert(
            t('serviceDetail.serverSignOutTitle'),
            t('serviceDetail.serverSignOutBody', { app: name }),
            [
                { text: t('common.cancel'), style: 'cancel' },
                {
                    text: t('serviceDetail.serverSignOutConfirm'),
                    style: 'destructive',
                    onPress: async () => {
                        setSigningOut(true);
                        try {
                            const auth = await fido2.authenticate(
                                credential.rpId,
                                credential.keyAlias,
                                credential.credentialId,
                                '', // no browser relay — wallet-only session
                                credential.serverRpId
                            );
                            if (!auth.sessionToken) {
                                throw new Error(t('errors.noSessionFromAuth'));
                            }
                            const sessions = await listMySessions(auth.sessionToken);
                            const mine = sessions.filter((s) => s.client_id === clientId);
                            for (const s of mine) {
                                await revokeSession(auth.sessionToken, s.sid);
                            }
                            Alert.alert(
                                t('serviceDetail.signedOutTitle'),
                                mine.length === 0
                                    ? t('serviceDetail.signedOutNone')
                                    : t('serviceDetail.signedOutRevoked', { count: mine.length })
                            );
                        } catch (e) {
                            Alert.alert(
                                t('serviceDetail.signOutFailedTitle'),
                                e instanceof Error ? e.message : t('serviceDetail.signOutFailedBody')
                            );
                        } finally {
                            setSigningOut(false);
                        }
                    }
                }
            ]
        );
    };

    // Spend consent withdrawal (acting-subject plan v2): the app may have
    // been allowed to spend the holder's credits at sign-in. Withdrawing is
    // keyed by the app's ATTESTED id from the last verified ceremony and
    // authenticates with the same credential, like the server sign-out. The
    // IdP revokes the backing session, so every service the app calls for
    // this holder refuses within a minute. Caps are changed at
    // privasys.id/account. Offered whenever an attested app id is known:
    // withdrawing a consent that never existed is a harmless no-op.
    // Hear from this app, or not. privasys.id drops a silenced app's
    // notifications at its relay (an access request still arrives), keyed by
    // a hash of this identity and the attested app id. Authenticates with the
    // credential this app knows, as withdrawing spend consent does, so the
    // switch is the holder's own act and asks for Face ID when tapped.
    const handleToggleMessages = async (allow: boolean) => {
        if (!runningAppId || !credential || savingMute) return;
        setSavingMute(true);
        try {
            const auth = await fido2.authenticate(
                credential.rpId,
                credential.keyAlias,
                credential.credentialId,
                '',
                credential.serverRpId
            );
            if (!auth.sessionToken) {
                throw new Error(t('errors.noSessionFromAuth'));
            }
            await setAppMuted(auth.sessionToken, runningAppId.toLowerCase(), !allow);
            useNotifyMutesStore.getState().setMuted(runningAppId, !allow);
        } catch (e) {
            Alert.alert(
                t('serviceDetail.messagesFailedTitle'),
                e instanceof Error ? e.message : t('serviceDetail.signOutFailedBody')
            );
        } finally {
            setSavingMute(false);
        }
    };

    const handleStopSpending = () => {
        if (!runningAppId || !credential) return;
        Alert.alert(
            t('serviceDetail.stopSpendingTitle'),
            t('serviceDetail.stopSpendingBody', { app: name }),
            [
                { text: t('common.cancel'), style: 'cancel' },
                {
                    text: t('serviceDetail.stopSpendingConfirm'),
                    style: 'destructive',
                    onPress: async () => {
                        setStoppingSpend(true);
                        try {
                            const auth = await fido2.authenticate(
                                credential.rpId,
                                credential.keyAlias,
                                credential.credentialId,
                                '',
                                credential.serverRpId
                            );
                            if (!auth.sessionToken) {
                                throw new Error(t('errors.noSessionFromAuth'));
                            }
                            try {
                                await revokeSpendConsent(auth.sessionToken, runningAppId);
                            } catch (e) {
                                // "no consent" means there was nothing to withdraw.
                                if (!(e instanceof Error && /no consent/i.test(e.message))) throw e;
                            }
                            Alert.alert(
                                t('serviceDetail.spendingStoppedTitle'),
                                t('serviceDetail.spendingStoppedBody', { app: name })
                            );
                        } catch (e) {
                            Alert.alert(
                                t('serviceDetail.stopSpendingFailedTitle'),
                                e instanceof Error ? e.message : t('serviceDetail.signOutFailedBody')
                            );
                        } finally {
                            setStoppingSpend(false);
                        }
                    }
                }
            ]
        );
    };

    const handleRemove = () => {
        Alert.alert(
            t('serviceDetail.removeTitle'),
            t('serviceDetail.removeBody', { app: name }),
            [
                { text: t('common.cancel'), style: 'cancel' },
                {
                    text: t('common.remove'),
                    style: 'destructive',
                    onPress: async () => {
                        setRemoving(true);
                        // End the relationship at the IdP FIRST: the app's way back to
                        // this holder (notifications, spend, asks) ends with it, and its
                        // browsers end as signed-out. Authenticates with the credential
                        // this app knows, as the other switches here do. If it fails
                        // (offline, the prompt cancelled), nothing is removed from the
                        // phone either: otherwise the app would vanish from the wallet
                        // while it can still spend and reach the holder, with no screen
                        // left to stop it from.
                        if (runningAppId && credential) {
                            try {
                                const auth = await fido2.authenticate(
                                    credential.rpId,
                                    credential.keyAlias,
                                    credential.credentialId,
                                    '',
                                    credential.serverRpId
                                );
                                if (!auth.sessionToken) {
                                    throw new Error(t('errors.noSessionFromAuth'));
                                }
                                await removeAppAtIdp(auth.sessionToken, runningAppId.toLowerCase());
                            } catch (e) {
                                console.warn('[SERVICE] remove at the identity provider failed:', e);
                                setRemoving(false);
                                Alert.alert(
                                    t('serviceDetail.removeFailedTitle', { app: name }),
                                    t('serviceDetail.removeFailedBody', { app: name })
                                );
                                return;
                            }
                        }
                        // Drop this app's trail + standing consent.
                        removeService(serviceKey);
                        useConsentStore.getState().removeStandingConsent(serviceKey);
                        // End any live sealed session this app bootstrapped, so
                        // "Remove" actually disconnects instead of leaving the
                        // relay session up (and the card standing) until its TTL.
                        const relaySessionIds = new Set(
                            traces.map((t) => t.sessionId).filter((v): v is string => !!v)
                        );
                        for (const s of sessions) {
                            if (relaySessionIds.has(s.sessionId) || hosts.has(s.rpId)) {
                                removeRelaySession(s.sessionId);
                            }
                        }
                        // The passkey credential and the trust row can be shared
                        // with OTHER apps (every IdP-brokered client rides the
                        // privasys.id rpId + one credential) — only remove them
                        // when no other app still uses them.
                        //
                        // The shared IdP credential is NEVER removable from an
                        // app card, categorically. The sharedness probe below
                        // cannot protect it: serviceHosts() deliberately omits
                        // the shared rpId (so unrelated cards don't merge), so
                        // for that credential the "no other app uses it" test
                        // always passes — which is how removing one app's card
                        // deleted the account's only platform credential and
                        // the next sign-in silently re-registered a brand-new
                        // identity (2026-07-30, the admin account). It is the
                        // account's owner credential for vault approvals; if it
                        // ever needs removing, that is an explicit identity
                        // operation, not a side effect of disconnecting an app.
                        const sharedIdpRp = new URL(
                            process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id'
                        ).hostname;
                        const otherTraces = useServiceSessionsStore
                            .getState()
                            .traces.filter((t) => t.serviceKey !== serviceKey);
                        const otherHosts = serviceHosts(otherTraces);
                        if (
                            credential &&
                            credential.rpId !== sharedIdpRp &&
                            !otherHosts.has(credential.rpId)
                        ) {
                            removeCredential(credential.credentialId);
                        }
                        if (app && !otherHosts.has(app.rpId)) {
                            removeTrustedApp(app.rpId);
                        }
                        router.replace('/(tabs)');
                    }
                }
            ]
        );
    };

    if (!latest && !app) {
        return (
            <>
                <RNView style={[styles.screen, { paddingTop: insets.top }]}>
                    <Text style={styles.notFound}>Service not found</Text>
                    <Pressable style={styles.backButton} onPress={() => router.back()}>
                        <Text style={styles.backButtonText}>{t('common.goBack')}</Text>
                    </Pressable>
                </RNView>
            </>
        );
    }

    const headerMeta = latest
        ? t('serviceDetail.headerMeta', {
            kind: t(KIND_LABEL_KEYS[latest.kind]),
            identity: t(IDENTITY_LABEL_KEYS[latest.identity])
        })
        : t('serviceDetail.headerMetaLegacy', {
            // TEE names are acronyms and stay upper-case in every language.
            type: teeType === 'none' ? t('identityKind.passkey') : teeType.toUpperCase(),
            when: app ? t('time.onDate', { when: new Date(app.lastVerified * 1000) }) : ''
        });

    return (
        <>
            <RNView style={styles.screen}>
                {/* Header */}
                {bandless ? (
                    <SubPageHeader title={t('serviceDetail.title')} />
                ) : (
                    <RNView style={[styles.header, { paddingTop: insets.top + 12 }]}>
                        <Pressable onPress={() => router.back()} style={styles.backArrow}>
                            <Ionicons name="chevron-back" size={24} color="#FFFFFF" />
                        </Pressable>
                        <Text style={styles.headerTitle}>{t('serviceDetail.title')}</Text>
                        <RNView style={{ width: 36 }} />
                    </RNView>
                )}

                <ScrollView contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}>
                    {/* Service icon + name */}
                    <RNView style={styles.serviceHeader}>
                        <RNView
                            style={[
                                styles.serviceIcon,
                                {
                                    backgroundColor:
                                        teeType === 'sgx'
                                            ? p.green
                                            : teeType === 'tdx'
                                              ? p.blue
                                              : '#8B5CF6'
                                }
                            ]}
                        >
                            <Ionicons
                                name={
                                    teeType === 'sgx'
                                        ? 'lock-closed'
                                        : teeType === 'tdx'
                                          ? 'shield-checkmark'
                                          : 'key'
                                }
                                size={28}
                                color="#FFFFFF"
                            />
                        </RNView>
                        <Text style={styles.serviceName}>{name}</Text>
                        <Text style={styles.serviceOrigin}>{primaryHost}</Text>
                        {otherPlatform ? (
                            <RNView style={styles.platformTag} testID="service-platform-tag">
                                <Text style={styles.platformTagText}>{t('common.testPlatform')}</Text>
                            </RNView>
                        ) : null}
                        <Text style={styles.serviceMeta}>{headerMeta}</Text>
                    </RNView>

                    {/* Live sealed session */}
                    {session && (
                        <RNView style={styles.card}>
                            <RNView style={styles.cardTitleRow}>
                                <Text style={styles.cardTitle}>{t('serviceDetail.sealedSession')}</Text>
                                <RNView style={styles.sealedBadge}>
                                    <RNView style={styles.sealedDot} />
                                    <Text style={styles.sealedText}>{t('serviceDetail.active')}</Text>
                                </RNView>
                            </RNView>
                            {/* Cipher suite names are protocol identifiers, not prose. */}
                            <DetailRow label={t('serviceDetail.transport')} value="AES-256-GCM (sealed CBOR)" />
                            <DetailRow label={t('serviceDetail.sessionId')} value={session.sessionId} mono />
                            <DetailRow label={t('serviceDetail.started')} value={t('time.onDateTime', { when: new Date(session.startedAt) })} />
                            <DetailRow label={t('serviceDetail.expires')} value={t('time.onDateTime', { when: new Date(session.expiresAt) })} />
                        </RNView>
                    )}

                    {/* Latest attestation */}
                    <RNView style={styles.card}>
                        <Text style={styles.cardTitle}>
                            {teeType === 'none' ? t('serviceDetail.connection') : t('serviceDetail.attestation')}
                        </Text>
                        <DetailRow
                            label={t('serviceDetail.type')}
                            value={teeType === 'none' ? t('serviceDetail.passkeyNoEnclave') : teeType.toUpperCase()}
                        />
                        {latestAtt ? (
                            <>
                                <DetailRow label={t('serviceDetail.enclave')} value={latestAtt.host} />
                                {/* MRENCLAVE / MRTD are measurement register names
                                    fixed by the Intel specs, never translated. */}
                                {latestAtt.mrenclave && <DetailRow label="MRENCLAVE" value={latestAtt.mrenclave} mono />}
                                {latestAtt.mrtd && <DetailRow label="MRTD" value={latestAtt.mrtd} mono />}
                                {latestAtt.codeHash && <DetailRow label={t('serviceDetail.codeHash')} value={latestAtt.codeHash} mono />}
                                {latestAtt.configRoot && <DetailRow label={t('serviceDetail.configRoot')} value={latestAtt.configRoot} mono />}
                                {latestAtt.imageRef && <DetailRow label={t('serviceDetail.image')} value={latestAtt.imageRef} />}
                                <DetailRow label={t('serviceDetail.verified')} value={t('time.onDateTime', { when: new Date(latestAtt.verifiedAt) })} />
                            </>
                        ) : app ? (
                            <>
                                {app.mrenclave && <DetailRow label="MRENCLAVE" value={app.mrenclave} mono />}
                                {app.mrtd && <DetailRow label="MRTD" value={app.mrtd} mono />}
                                {app.codeHash && <DetailRow label={t('serviceDetail.codeHash')} value={app.codeHash} mono />}
                                {app.configRoot && <DetailRow label={t('serviceDetail.configRoot')} value={app.configRoot} mono />}
                                <DetailRow label={t('serviceDetail.origin')} value={app.origin} />
                            </>
                        ) : null}
                        {credential && (
                            <DetailRow
                                label={t('serviceDetail.registered')}
                                value={t('time.onDate', { when: new Date(credential.registeredAt * 1000) })}
                            />
                        )}
                    </RNView>

                    {/* Code provenance — which published build this app is
                        currently running (server-computed digest / measurement
                        match), with links to the release and the source. */}
                    {releases && (releases.workload?.url || releases.os?.url) && (
                        <RNView style={styles.card}>
                            <Text style={styles.cardTitle}>{t('serviceDetail.codeProvenance')}</Text>
                            {releases.workload?.url ? (
                                <ReleaseLink
                                    label={t('serviceDetail.appRelease')}
                                    value={releases.workload.label ?? t('serviceDetail.view')}
                                    url={releases.workload.url}
                                    match={releases.workload.matches}
                                />
                            ) : null}
                            {releases.os?.url ? (
                                <ReleaseLink
                                    label={t('serviceDetail.enclaveOs')}
                                    value={releases.os.tag ?? t('serviceDetail.view')}
                                    url={releases.os.url}
                                    match={
                                        releases.os.status === 'verified'
                                            ? true
                                            : releases.os.status === 'mismatch'
                                              ? false
                                              : undefined
                                    }
                                />
                            ) : null}
                            <Text style={styles.provNote}>{t('serviceDetail.provenanceNote')}</Text>
                        </RNView>
                    )}

                    {/* Shared attributes — the most recent share, at a glance
                        (the per-session breakdown lives in the trail below). */}
                    {(lastSharedTrace || legacyShared) && (
                        <RNView style={styles.card}>
                            <RNView style={styles.cardTitleRow}>
                                <Text style={styles.cardTitle}>{t('serviceDetail.sharedAttributes')}</Text>
                                <Text style={styles.traceCount}>
                                    {formatWhen(
                                        lastSharedTrace
                                            ? lastSharedTrace.startedAt
                                            : legacyShared!.consentedAt * 1000,
                                        t
                                    )}
                                </Text>
                            </RNView>
                            {lastSharedTrace
                                ? lastSharedTrace.sharedAttributes!.map((s) => (
                                      <SharedAttributeRow
                                          key={s.key}
                                          label={ATTRIBUTE_MAP[s.key] ? attributeLabel(s.key) : s.key}
                                          value={sharedValueText(s, profile, t)}
                                          gov={!!s.gov}
                                      />
                                  ))
                                : legacyShared!.approvedAttributes.map((key) => {
                                      const gov = !!ATTRIBUTE_MAP[key]?.identityVerifiable;
                                      return (
                                          <SharedAttributeRow
                                              key={key}
                                              label={attributeLabel(key)}
                                              value={sharedValueText({ key, gov }, profile, t)}
                                              gov={gov}
                                          />
                                      );
                                  })}
                        </RNView>
                    )}

                    {/* Session trail — every ceremony for this app. */}
                    {traces.length > 0 && (
                        <RNView style={styles.card}>
                            <RNView style={styles.cardTitleRow}>
                                <Text style={styles.cardTitle}>{t('serviceDetail.sessions')}</Text>
                                <Text style={styles.traceCount}>{traces.length}</Text>
                            </RNView>
                            {traces.map((t) => (
                                <TraceRow
                                    key={t.id}
                                    trace={t}
                                    expanded={expandedId === t.id}
                                    onToggle={() => setExpandedId(expandedId === t.id ? null : t.id)}
                                />
                            ))}
                        </RNView>
                    )}

                    {/* Sign out from server (per-app token revocation) */}
                    {clientId && credential && (
                        <Pressable
                            style={[styles.signOutButton, signingOut && styles.removeButtonDisabled]}
                            onPress={handleServerSignOut}
                            disabled={signingOut}
                        >
                            <Ionicons name="log-out-outline" size={18} color={p.infoText} />
                            <Text style={styles.signOutButtonText}>
                                {signingOut ? t('serviceDetail.signingOut') : t('serviceDetail.serverSignOut')}
                            </Text>
                        </Pressable>
                    )}

                    {/* Messages from this app: on unless the holder silenced it */}
                    {runningAppId && credential && (
                        <RNView style={styles.messagesRow}>
                            <Ionicons name="notifications-outline" size={18} color={p.infoText} />
                            <RNView style={{ flex: 1 }}>
                                <Text style={styles.messagesTitle}>{t('serviceDetail.messagesTitle')}</Text>
                                <Text style={styles.messagesHint}>{t('serviceDetail.messagesHint')}</Text>
                            </RNView>
                            {savingMute ? (
                                <ActivityIndicator size="small" color={p.infoText} />
                            ) : (
                                <Switch
                                    value={!muted}
                                    onValueChange={(allow) => void handleToggleMessages(allow)}
                                    accessibilityLabel={t('serviceDetail.messagesTitle')}
                                />
                            )}
                        </RNView>
                    )}

                    {/* Stop this app spending the holder's credits */}
                    {runningAppId && credential && (
                        <Pressable
                            style={[styles.signOutButton, stoppingSpend && styles.removeButtonDisabled]}
                            onPress={handleStopSpending}
                            disabled={stoppingSpend}
                        >
                            <Ionicons name="wallet-outline" size={18} color={p.infoText} />
                            <Text style={styles.signOutButtonText}>
                                {stoppingSpend ? t('serviceDetail.stoppingSpending') : t('serviceDetail.stopSpending')}
                            </Text>
                        </Pressable>
                    )}

                    {/* Remove */}
                    <Pressable
                        style={[styles.removeButton, removing && styles.removeButtonDisabled]}
                        onPress={handleRemove}
                        disabled={removing}
                    >
                        <Ionicons name="trash-outline" size={18} color={p.danger} />
                        <Text style={styles.removeButtonText}>{t('serviceDetail.removeTitle')}</Text>
                    </Pressable>
                </ScrollView>
            </RNView>
        </>
    );
}

/** One ceremony in the trail: collapsed = one line (kind + when); expanded =
 *  the full audit record for that session. */
function TraceRow({
    trace,
    expanded,
    onToggle
}: {
    trace: SessionTrace;
    expanded: boolean;
    onToggle: () => void;
}) {
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const { t } = useTranslation();
    // Needed to show what a value-revealing disclosure actually disclosed —
    // the wallet's own copy of the certified field, not the credential.
    const profile = useProfileStore((s) => s.profile);
    const shared = trace.sharedAttributes ?? [];
    const denied = trace.deniedAttributes ?? [];
    return (
        <RNView style={styles.traceRow}>
            <Pressable style={styles.traceHeader} onPress={onToggle}>
                <RNView style={styles.traceInfo}>
                    <Text style={styles.traceKind}>{t(KIND_LABEL_KEYS[trace.kind])}</Text>
                    <Text style={styles.traceWhen}>{formatWhen(trace.startedAt, t)}</Text>
                </RNView>
                <RNView style={styles.traceRight}>
                    {shared.length > 0 && (
                        <Text style={styles.traceShared}>
                            {t('serviceDetail.sharedCount', { count: shared.length })}
                        </Text>
                    )}
                    <Ionicons
                        name={expanded ? 'chevron-up' : 'chevron-down'}
                        size={16}
                        color={p.textMuted}
                    />
                </RNView>
            </Pressable>
            {expanded && (
                <RNView style={styles.traceBody}>
                    {trace.requestedBy && (
                        <Text style={styles.traceAgent}>
                            {t('serviceDetail.requestedBy', { agent: trace.requestedBy })}
                        </Text>
                    )}
                    {trace.detail && <Text style={styles.traceDetail}>{trace.detail}</Text>}
                    <DetailRow label={t('serviceDetail.identity')} value={t(IDENTITY_LABEL_KEYS[trace.identity])} />
                    {trace.channel && (
                        <DetailRow
                            label={t('serviceDetail.via')}
                            value={trace.channel === 'qr' ? t('serviceDetail.viaQr') : t('serviceDetail.viaPush')}
                        />
                    )}
                    <DetailRow label={t('serviceDetail.signedIn')} value={t('time.onDateTime', { when: new Date(trace.startedAt) })} />
                    {trace.expiresAt ? (
                        <DetailRow
                            label={trace.expiresAt > Date.now()
                                ? t('serviceDetail.sessionExpires')
                                : t('serviceDetail.sessionExpired')}
                            value={t('time.onDateTime', { when: new Date(trace.expiresAt) })}
                        />
                    ) : trace.oneShot ? (
                        <DetailRow label={t('serviceDetail.session')} value={t('serviceDetail.oneTimeSession')} />
                    ) : null}
                    {trace.requestedAttributes && trace.requestedAttributes.length > 0 && (
                        <DetailRow
                            label={t('serviceDetail.requested')}
                            value={trace.requestedAttributes.map((k) => attributeLabel(k)).join(', ')}
                        />
                    )}
                    {shared.length > 0 && (
                        <RNView style={styles.sharedBlock}>
                            <Text style={styles.sharedBlockTitle}>{t('serviceDetail.sharedWithSession')}</Text>
                            {shared.map((s) => (
                                <RNView key={s.key} style={styles.sharedRow}>
                                    <RNView style={styles.sharedInfo}>
                                        <Text style={styles.sharedLabel}>
                                            {ATTRIBUTE_MAP[s.key] ? attributeLabel(s.key) : s.key}
                                        </Text>
                                        <Text style={styles.sharedValue} numberOfLines={1}>
                                            {sharedValueText(s, profile, t)}
                                        </Text>
                                    </RNView>
                                    {s.gov && (
                                        <RNView style={styles.verifiedBadge}>
                                            <Ionicons name="shield-checkmark" size={12} color={p.infoText} />
                                            <Text style={styles.verifiedText}>{t('serviceDetail.proof')}</Text>
                                        </RNView>
                                    )}
                                </RNView>
                            ))}
                        </RNView>
                    )}
                    {denied.length > 0 && (
                        <DetailRow
                            label={t('serviceDetail.notShared')}
                            value={denied.map((k) => attributeLabel(k)).join(', ')}
                        />
                    )}
                    {(trace.attestations ?? []).map((a) => (
                        <RNView key={`${a.host}-${a.verifiedAt}`} style={styles.attBlock}>
                            <Text style={styles.sharedBlockTitle}>
                                {t('serviceDetail.enclaveHost', { host: a.host })}
                            </Text>
                            <DetailRow label="TEE" value={a.teeType.toUpperCase()} />
                            {a.mrenclave && <DetailRow label="MRENCLAVE" value={shortHex(a.mrenclave, t)} mono />}
                            {a.mrtd && <DetailRow label="MRTD" value={shortHex(a.mrtd, t)} mono />}
                            {a.codeHash && <DetailRow label={t('serviceDetail.codeHash')} value={shortHex(a.codeHash, t)} mono />}
                            <DetailRow label={t('serviceDetail.verified')} value={t('time.onDateTime', { when: new Date(a.verifiedAt) })} />
                        </RNView>
                    ))}
                </RNView>
            )}
        </RNView>
    );
}

function SharedAttributeRow({ label, value, gov }: { label: string; value: string; gov: boolean }) {
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    return (
        <RNView style={styles.sharedRow}>
            <RNView style={styles.sharedInfo}>
                <Text style={styles.sharedLabel}>{label}</Text>
                <Text style={styles.sharedValue} numberOfLines={1}>
                    {value}
                </Text>
            </RNView>
            {gov && (
                <RNView style={styles.verifiedBadge}>
                    <Ionicons name="shield-checkmark" size={12} color={p.infoText} />
                    <Text style={styles.verifiedText}>Proof</Text>
                </RNView>
            )}
        </RNView>
    );
}

/** A release/source link with an optional server-computed match badge. */
function ReleaseLink({
    label,
    value,
    url,
    match
}: {
    label: string;
    value: string;
    url: string;
    match?: boolean;
}) {
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    return (
        <Pressable style={styles.detailRow} onPress={() => void Linking.openURL(url)}>
            <Text style={styles.detailLabel}>{label}</Text>
            <RNView style={styles.provValueWrap}>
                {match === true ? (
                    <Ionicons name="checkmark-circle" size={14} color={p.infoText} />
                ) : match === false ? (
                    <Ionicons name="alert-circle" size={14} color={p.danger} />
                ) : null}
                <Text style={styles.provLink} numberOfLines={1}>
                    {value}
                </Text>
                <Ionicons name="open-outline" size={13} color={p.infoText} />
            </RNView>
        </Pressable>
    );
}

function DetailRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    return (
        <RNView style={styles.detailRow}>
            <Text style={styles.detailLabel}>{label}</Text>
            <Text style={[styles.detailValue, mono && styles.mono]} selectable numberOfLines={2}>
                {value}
            </Text>
        </RNView>
    );
}

const makeStyles = (p: Palette) => StyleSheet.create({
    screen: { flex: 1, backgroundColor: p.screenBg },
    header: {
        backgroundColor: p.green,
        paddingHorizontal: 16,
        paddingBottom: 16,
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        borderBottomLeftRadius: 28,
        borderBottomRightRadius: 28
    },
    backArrow: {
        width: 36,
        height: 36,
        borderRadius: 18,
        backgroundColor: 'rgba(255,255,255,0.2)',
        alignItems: 'center',
        justifyContent: 'center'
    },
    headerTitle: {
        fontSize: 17,
        fontWeight: '600',
        color: '#FFFFFF'
    },
    content: { padding: 20, paddingTop: 32 },
    serviceHeader: { alignItems: 'center', marginBottom: 28 },
    serviceIcon: {
        width: 56,
        height: 56,
        borderRadius: 16,
        alignItems: 'center',
        justifyContent: 'center',
        marginBottom: 12
    },
    serviceName: {
        fontSize: 20,
        fontWeight: '700',
        color: p.textPrimary,
        textAlign: 'center',
        marginBottom: 2
    },
    serviceOrigin: {
        fontSize: 12,
        color: p.textMuted,
        textAlign: 'center',
        fontFamily: 'Inter',
        marginBottom: 4
    },
    serviceMeta: { fontSize: 13, color: p.textSecondary },
    platformTag: {
        alignSelf: 'center',
        borderRadius: 999,
        borderWidth: 1,
        borderColor: p.warnText,
        paddingHorizontal: 10,
        paddingVertical: 2,
        marginBottom: 6,
    },
    platformTagText: { fontSize: 11, fontWeight: '600', color: p.warnText, letterSpacing: 0.5, textTransform: 'uppercase' },
    card: {
        backgroundColor: p.card,
        borderRadius: 16,
        padding: 16,
        marginBottom: 24,
        shadowColor: '#000',
        shadowOffset: { width: 0, height: 2 },
        shadowOpacity: 0.06,
        shadowRadius: 8,
        elevation: 2
    },
    cardTitle: {
        fontSize: 14,
        fontWeight: '700',
        color: p.textSecondary,
        letterSpacing: 0.5,
        marginBottom: 12
    },
    cardTitleRow: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        marginBottom: 12
    },
    traceCount: { fontSize: 12, fontWeight: '700', color: p.textMuted },
    traceRow: {
        borderTopWidth: 0.5,
        borderTopColor: p.cardAlt
    },
    traceHeader: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        paddingVertical: 12
    },
    traceInfo: { flex: 1 },
    traceKind: { fontSize: 15, fontWeight: '600', color: p.textPrimary },
    traceWhen: { fontSize: 12, color: p.textMuted, marginTop: 1 },
    traceRight: { flexDirection: 'row', alignItems: 'center', gap: 8 },
    traceShared: { fontSize: 12, fontWeight: '600', color: p.infoText },
    traceBody: { paddingBottom: 12 },
    traceAgent: {
        fontSize: 13,
        color: p.warnText,
        backgroundColor: p.warnBg,
        borderRadius: 8,
        paddingVertical: 8,
        paddingHorizontal: 10,
        marginBottom: 8
    },
    traceDetail: { fontSize: 13, color: p.textSecondary, marginBottom: 8 },
    sharedBlock: { marginTop: 8 },
    sharedBlockTitle: {
        fontSize: 12,
        fontWeight: '700',
        color: p.textMuted,
        letterSpacing: 0.4,
        textTransform: 'uppercase',
        marginBottom: 4
    },
    attBlock: { marginTop: 10 },
    sealedBadge: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 6,
        backgroundColor: p.successBg,
        paddingHorizontal: 8,
        paddingVertical: 3,
        borderRadius: 10
    },
    sealedDot: {
        width: 6,
        height: 6,
        borderRadius: 3,
        backgroundColor: p.green
    },
    sealedText: {
        fontSize: 11,
        fontWeight: '600',
        color: p.successText
    },
    sharedRow: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 10,
        paddingVertical: 8,
        borderTopWidth: 0.5,
        borderTopColor: p.cardAlt
    },
    sharedInfo: { flex: 1 },
    sharedLabel: { fontSize: 14, fontWeight: '600', color: p.textPrimary },
    sharedValue: { fontSize: 13, color: p.textSecondary, marginTop: 1 },
    verifiedBadge: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 4,
        backgroundColor: p.infoBg,
        borderRadius: 8,
        paddingVertical: 4,
        paddingHorizontal: 8
    },
    verifiedText: { fontSize: 11, fontWeight: '700', color: p.infoText },
    detailRow: {
        flexDirection: 'row',
        justifyContent: 'space-between',
        paddingVertical: 10,
        borderBottomWidth: StyleSheet.hairlineWidth,
        borderBottomColor: p.border
    },
    detailLabel: { fontSize: 13, color: p.textSecondary, flex: 1 },
    detailValue: { fontSize: 13, color: p.textPrimary, flex: 2, textAlign: 'right' },
    mono: { fontFamily: 'Inter' },
    provValueWrap: { flexDirection: 'row', alignItems: 'center', gap: 5, flex: 2, justifyContent: 'flex-end' },
    provLink: { fontSize: 13, fontWeight: '600', color: p.infoText, flexShrink: 1 },
    provNote: { fontSize: 11, color: p.textMuted, marginTop: 8 },
    signOutButton: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 8,
        backgroundColor: p.card,
        borderRadius: 12,
        paddingVertical: 14,
        borderWidth: 1,
        borderColor: p.infoText,
        marginBottom: 12
    },
    signOutButtonText: { fontSize: 16, fontWeight: '600', color: p.infoText },
    messagesRow: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 12,
        backgroundColor: p.card,
        borderRadius: 12,
        paddingVertical: 12,
        paddingHorizontal: 14,
        marginBottom: 12
    },
    messagesTitle: { fontSize: 16, fontWeight: '600', color: p.textPrimary },
    messagesHint: { fontSize: 12.5, lineHeight: 18, color: p.textSecondary, marginTop: 2 },
    removeButton: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 8,
        backgroundColor: p.card,
        borderRadius: 12,
        paddingVertical: 14,
        borderWidth: 1,
        borderColor: p.danger
    },
    removeButtonDisabled: { opacity: 0.5 },
    removeButtonText: { fontSize: 16, fontWeight: '600', color: p.danger },
    notFound: { fontSize: 18, textAlign: 'center', marginTop: 100, color: p.textSecondary },
    backButton: {
        alignSelf: 'center',
        marginTop: 20,
        backgroundColor: p.action,
        borderRadius: 12,
        paddingHorizontal: 24,
        paddingVertical: 12
    },
    backButtonText: { color: '#fff', fontSize: 16, fontWeight: '600' }
});
