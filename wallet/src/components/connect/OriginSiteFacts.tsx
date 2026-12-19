// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A site that signs in with no registered client, as privasys.id states it
 * (services/sign-in-request originSitePart): its registrable domain large, its
 * full host beneath, always "Not registered with Privasys", and "Development
 * site on this computer" for a site on localhost. Both names are ASCII as
 * given: a name in another script shows as its punycode, so it cannot pass
 * for a known one. Nothing here is a name the page chose.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useTranslation } from 'react-i18next';
import { StyleSheet, View as RNView } from 'react-native';

import { Text, usePalette } from '@/components/Themed';
import type { QRPayload } from '@/services/sign-in-payload';

export function OriginSiteFacts({ site }: { site: NonNullable<QRPayload['originSite']> }) {
    const { t } = useTranslation();
    const p = usePalette();
    return (
        <RNView style={styles.box} testID="origin-site">
            <Text style={[styles.domain, { color: p.textPrimary }]} selectable testID="origin-site-domain">
                {site.domain}
            </Text>
            <Text style={[styles.host, { color: p.textSecondary }]} selectable testID="origin-site-host">
                {site.host}
            </Text>
            <RNView style={[styles.note, { backgroundColor: p.warnBg }]} testID="origin-site-unregistered">
                <Ionicons name="alert-circle-outline" size={15} color={p.warnText} />
                <Text style={[styles.noteText, { color: p.warnText }]}>{t('connect.originNotRegistered')}</Text>
            </RNView>
            {site.development ? (
                <RNView style={[styles.note, { backgroundColor: p.warnBg }]} testID="origin-site-development">
                    <Ionicons name="laptop-outline" size={15} color={p.warnText} />
                    <Text style={[styles.noteText, { color: p.warnText }]}>{t('connect.originDevelopment')}</Text>
                </RNView>
            ) : null}
        </RNView>
    );
}

const styles = StyleSheet.create({
    box: { alignSelf: 'stretch', gap: 6, marginBottom: 14 },
    domain: { fontSize: 22, lineHeight: 28, fontWeight: '700' },
    host: { fontSize: 14, lineHeight: 20 },
    note: { flexDirection: 'row', alignItems: 'center', gap: 6, borderRadius: 10, paddingVertical: 6, paddingHorizontal: 10, marginTop: 4 },
    noteText: { flex: 1, fontSize: 13, lineHeight: 18, fontWeight: '600' },
});
