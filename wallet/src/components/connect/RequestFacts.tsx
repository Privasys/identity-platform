// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Where a sign-in request came from, as privasys.id saw it. Every line is
 * always there: a page or a browser that is not known says so. Nothing here is
 * called verified, because a program can name any registered page.
 */

import { StyleSheet, View as RNView } from 'react-native';
import { useTranslation } from 'react-i18next';

import { Text, usePalette } from '@/components/Themed';
import type { QRPayload } from '@/services/sign-in-payload';
import { askedFrom } from '@/services/sign-in-request';
import { browserName } from '@/utils/browser-name';

export function RequestFacts({ qr }: { qr: QRPayload }) {
    const { t } = useTranslation();
    const p = usePalette();
    const site = askedFrom(qr);
    if (!qr.facts && !site) return null;
    const { page, userAgent, address } = qr.facts ?? { page: '', userAgent: '', address: '' };
    const b = browserName(userAgent);
    // One more app for a live session: only the page that asked, when it is
    // not the app's own. The frame names it; nothing here relies on it.
    const rows: [string, string][] = !qr.facts ? [[t('connect.requestPage'), site!]] : [
        [t('connect.requestService'), qr.appName ?? ''],
        [t('connect.requestPage'), page || t('connect.noPageNamed')],
        [t('connect.requestBrowser'), b ? t('connect.browserOn', b) : t('connect.unknownBrowser')],
        [t('connect.requestAddress'), address || t('common.notRecorded')],
    ];
    return (
        <RNView style={[styles.box, { backgroundColor: p.card, borderColor: p.border }]} testID="request-facts">
            {rows.map(([label, value]) => (
                <RNView key={label} style={styles.row}>
                    <Text style={[styles.label, { color: p.textSecondary }]}>{label}</Text>
                    {/* Never shortened: an ellipsis can hide the end of an address. */}
                    <Text style={[styles.value, { color: p.textPrimary }]}>{value}</Text>
                </RNView>
            ))}
        </RNView>
    );
}

const styles = StyleSheet.create({
    box: { alignSelf: 'stretch', borderWidth: 1, borderRadius: 14, padding: 14, gap: 10, marginBottom: 16 },
    row: { flexDirection: 'row', gap: 12 },
    label: { width: 92, fontSize: 14, lineHeight: 20 },
    value: { flex: 1, fontSize: 15, lineHeight: 20, fontWeight: '500' },
});
