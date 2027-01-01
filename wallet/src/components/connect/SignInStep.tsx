// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The sign-in screen: the one screen a request from an app the holder already
 * uses can show before its ceremony (when, see signInGate).
 *
 * Always: where the request came from, the enclave it connects to, and the
 * agent that made it, when one did. Only when the app asks for data: which
 * attributes leave the wallet, and whether the decision is remembered. The
 * button says what approving does: "Share (n)" with data, "Approve" without.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { DeviceFacts } from '@/components/connect/DeviceFacts';
import { OriginSiteFacts } from '@/components/connect/OriginSiteFacts';
import { OwnPasskeysNote } from '@/components/connect/OwnPasskeysNote';
import { RequestFacts } from '@/components/connect/RequestFacts';
import { DataRequestConsent } from '@/components/DataRequestConsent';
import { Text, usePalette } from '@/components/Themed';
import { identifyingWarning } from '@/services/attributes';
import { PRESENCE_KEY, type SignInConsentItem } from '@/services/sign-in-attributes';
import type { QRPayload } from '@/services/sign-in-payload';
import { appName } from '@/utils/app-name';
import { appNameOrHost } from '@/utils/hidden-chars';

export function SignInStep({
    qr,
    items,
    selected,
    onToggle,
    remember,
    onRememberChange,
    onDeny,
    onApprove,
}: {
    qr: QRPayload;
    /** The data the app asks for; empty when it asks for none. */
    items: SignInConsentItem[];
    selected: Set<string>;
    onToggle: (key: string) => void;
    remember: boolean;
    onRememberChange: (value: boolean) => void;
    onDeny: () => void;
    onApprove: () => void;
}) {
    const insets = useSafeAreaInsets();
    const { t } = useTranslation();
    const p = usePalette();
    const stepUp = qr.mode === 'attribute-step-up';
    const name = appNameOrHost(qr.appName, qr.appHost ?? qr.rpId) || appName(qr.appHost ?? qr.rpId);
    const hasData = items.length > 0;
    // From the details that will be shared (the essential ones and those
    // switched on), as the holder toggles them, and only from the wallet's own
    // copy of the canonical attributes (identifyingWarning).
    const identifying = identifyingWarning(items.filter((i) => i.essential || selected.has(i.key)).map((i) => i.key));
    return (
        // NO paddingTop here. DataRequestConsent puts the inset INSIDE its
        // green header (contentTopInset + 14), the way AttestationView does,
        // so the band fills the status bar. Padding the wrapper as well would
        // push the whole header down, show the screen background above it,
        // and apply the inset twice.
        <RNView style={{ flex: 1 }}>
            <DataRequestConsent
                // A step-up adds data to a session already open: it is not a
                // sign-in, and the title does not call it one.
                title={stepUp ? t('consent.requestTitle') : t('connect.signInRequest')}
                appName={name}
                origin={qr.originSite ? qr.originSite.host : qr.clientId || qr.rpId}
                contentTopInset={insets.top}
                header={
                    <>
                        {/* A usage dashboard: whose usage, and where it goes
                            back to, as privasys.id's records name them. */}
                        {qr.insightsCard ? (
                            <Text style={[styles.insights, { color: p.textPrimary }]} testID="sign-in-insights">
                                {t('connect.insightsSee', {
                                    app: appNameOrHost(qr.insightsCard.appName, qr.insightsCard.returnHost),
                                    host: qr.insightsCard.returnHost,
                                })}
                            </Text>
                        ) : null}
                        {/* A site with no registered client: its domain, its
                            host, and that it is not registered. */}
                        {qr.originSite ? <OriginSiteFacts site={qr.originSite} /> : null}
                        {/* What privasys.id says of the request, or else the
                            host it connects to: never what it calls itself. */}
                        {qr.device ? (
                            <DeviceFacts qr={qr} />
                        ) : qr.facts ? (
                            <RequestFacts qr={qr} />
                        ) : (
                            <Text style={[styles.host, { color: p.textPrimary }]}>{qr.appHost ?? qr.rpId}</Text>
                        )}
                        <OwnPasskeysNote qr={qr} />
                        {/* The enclave the sealed session is bound to, which
                            is not the identity provider. */}
                        {qr.facts && qr.appHost ? (
                            <RNView style={[styles.endpointRow, { backgroundColor: p.infoBg }]}>
                                <Ionicons name="lock-closed" size={12} color={p.infoText} />
                                <Text style={[styles.endpoint, { color: p.infoText }]}>{qr.appHost}</Text>
                            </RNView>
                        ) : null}
                        {qr.requestedBy ? (
                            <RNView
                                style={[styles.agentBanner, { backgroundColor: p.warnBg, borderColor: p.warnBorder }]}
                                testID="sign-in-agent"
                            >
                                <Text style={[styles.agentText, { color: p.warnText }]}>
                                    {t('connect.requestedByAgent', { agent: qr.requestedBy })}
                                </Text>
                            </RNView>
                        ) : null}
                    </>
                }
                warning={identifying === 'alone'
                    ? t('consent.identifiesAlone', { app: name })
                    : identifying === 'combined'
                        ? t('consent.identifiesCombined')
                        : undefined}
                sectionTitle={stepUp ? t('connect.consentTitleStepUp') : t('connect.consentTitle')}
                sectionDescription={stepUp
                    ? t('connect.consentDescriptionStepUp')
                    : t('connect.consentDescription', { app: name })}
                items={items.map((i) => ({
                    key: i.key,
                    label: i.label,
                    // The value the relying party actually receives, when
                    // there is one to show honestly.
                    value: i.preview,
                    // Stands in when there is not. A gov attribute disclosed
                    // as a token yields a predicate, not the value behind it,
                    // and the row has to say so rather than sit blank next to
                    // a line promising "these exact values".
                    note: i.key === PRESENCE_KEY
                        ? t('connect.sublabelPresence')
                        : !i.hasValue
                            ? t('connect.sublabelWillBeVerified')
                            : i.preview
                                ? undefined
                                : t('consent.proofOnly'),
                    missing: !i.hasValue,
                    required: i.essential,
                    gov: i.gov,
                    toggle: {
                        value: selected.has(i.key),
                        onChange: () => onToggle(i.key),
                        disabled: i.essential,
                    },
                }))}
                note={items.some((i) => i.gov) ? t('connect.consentGovNote') : undefined}
                // Never offered for a device sign-in: a device code is approved each time.
                persistent={hasData && qr.device !== true ? { value: remember, onChange: onRememberChange } : undefined}
                approveLabel={hasData ? t('connect.share') : t('attestation.approve')}
                approveCount={hasData ? selected.size : undefined}
                onDeny={onDeny}
                onApprove={onApprove}
            />
        </RNView>
    );
}

const styles = StyleSheet.create({
    host: { fontSize: 17, fontWeight: '600', marginBottom: 16 },
    insights: { fontSize: 16, fontWeight: '600', marginBottom: 12 },
    endpointRow: {
        flexDirection: 'row',
        alignItems: 'center',
        alignSelf: 'flex-start',
        gap: 6,
        borderRadius: 8,
        paddingHorizontal: 10,
        paddingVertical: 6,
        marginBottom: 16,
    },
    endpoint: { fontSize: 13, fontFamily: 'Inter', flexShrink: 1 },
    agentBanner: {
        paddingVertical: 10,
        paddingHorizontal: 14,
        borderRadius: 10,
        borderWidth: 1,
        marginBottom: 16,
    },
    agentText: { fontSize: 13, fontFamily: 'Inter' },
});
