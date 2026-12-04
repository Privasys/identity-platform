// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The standalone sign-in consent screen: which of the requested attributes
 * leave the wallet for this app, and whether the decision is remembered.
 * Shown when the approval screen did not already carry the checklist.
 */

import { View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { RequestFacts } from '@/components/connect/RequestFacts';
import { DataRequestConsent } from '@/components/DataRequestConsent';
import { PRESENCE_KEY, type SignInConsentItem } from '@/services/sign-in-attributes';
import type { QRPayload } from '@/services/sign-in-payload';
import { appName } from '@/utils/app-name';

export function SignInConsentStep({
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
    return (
        // NO paddingTop here. DataRequestConsent puts the inset INSIDE its
        // green header (contentTopInset + 14), the way AttestationView does,
        // so the band fills the status bar. Padding the wrapper as well would
        // push the whole header down, show the screen background above it,
        // and apply the inset twice.
        <RNView style={{ flex: 1 }}>
            <DataRequestConsent
                title={t('consent.requestTitle')}
                appName={qr.appName || appName(qr.appHost ?? qr.rpId)}
                origin={qr.clientId || qr.rpId}
                contentTopInset={insets.top}
                header={<RequestFacts qr={qr} />}
                sectionTitle={qr.mode === 'attribute-step-up'
                    ? t('connect.consentTitleStepUp')
                    : t('connect.consentTitle')}
                sectionDescription={qr.mode === 'attribute-step-up'
                    ? t('connect.consentDescriptionStepUp')
                    : t('connect.consentDescription', {
                        app: qr.appName || appName(qr.appHost ?? qr.rpId),
                    })}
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
                note={
                    items.some((i) => i.gov)
                        ? t('connect.consentGovNote')
                        : undefined
                }
                persistent={{ value: remember, onChange: onRememberChange }}
                approveLabel={t('connect.share')}
                approveCount={selected.size}
                onDeny={onDeny}
                onApprove={onApprove}
            />
        </RNView>
    );
}
