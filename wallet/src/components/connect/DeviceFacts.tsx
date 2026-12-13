// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A device sign-in's card (a terminal or another device asking, such as
 * `privasys auth login`): the code to compare with the terminal, the platform,
 * what approving grants, and where the sign-in started. Every value is what
 * privasys.id states, and the passkey signs over exactly these
 * (privasys-device-signin/v1). No page or browser: a device has neither.
 */

import { StyleSheet, View as RNView } from 'react-native';
import { useTranslation } from 'react-i18next';

import { Text, usePalette } from '@/components/Themed';
import type { QRPayload } from '@/services/sign-in-payload';

/** The platform a token is for, as the card names it. */
function platformName(platform: string, t: (k: string) => string): string {
    if (platform === 'privasys-platform') return t('vaultApprovals.platformProduction');
    if (platform === 'privasys-platform-test') return t('connect.devicePlatformTest');
    return platform;
}

export function DeviceFacts({ qr }: { qr: QRPayload }) {
    const { t } = useTranslation();
    const p = usePalette();
    const card = qr.deviceCard;
    // Before privasys.id states the device facts, only the service and the
    // address that asked are known.
    const startedFrom = card?.startedFrom ?? qr.facts?.address ?? '';
    const rows: [string, string][] = [
        [t('connect.requestService'), qr.appName ?? ''],
        ...(card ? ([[t('vaultApprovals.vaultPlatform'), platformName(card.platform, t)]] as [string, string][]) : []),
        [t('connect.deviceStartedFrom'), startedFrom || t('common.notRecorded')],
    ];
    return (
        <RNView style={[styles.box, { backgroundColor: p.card, borderColor: p.border }]} testID="device-facts">
            {card ? (
                <RNView style={[styles.codeBox, { backgroundColor: p.infoBg }]} testID="device-code">
                    <Text style={[styles.code, { color: p.textPrimary }]} selectable>
                        {card.userCode}
                    </Text>
                    <Text style={[styles.codeHint, { color: p.infoText }]}>{t('connect.deviceCodeCheck')}</Text>
                </RNView>
            ) : null}
            {rows.map(([label, value]) => (
                <RNView key={label} style={styles.row}>
                    <Text style={[styles.label, { color: p.textSecondary }]}>{label}</Text>
                    <Text style={[styles.value, { color: p.textPrimary }]}>{value}</Text>
                </RNView>
            ))}
            <Text style={[styles.access, { color: p.warnText, backgroundColor: p.warnBg }]} testID="device-access">
                {t('connect.deviceAccess')}
            </Text>
        </RNView>
    );
}

const styles = StyleSheet.create({
    box: { alignSelf: 'stretch', borderWidth: 1, borderRadius: 14, padding: 14, gap: 10, marginBottom: 16 },
    codeBox: { borderRadius: 12, paddingVertical: 14, paddingHorizontal: 12, alignItems: 'center', gap: 6 },
    code: { fontSize: 30, lineHeight: 36, fontWeight: '700', letterSpacing: 3, fontFamily: 'monospace' },
    codeHint: { fontSize: 13, lineHeight: 18, textAlign: 'center' },
    row: { flexDirection: 'row', gap: 12 },
    label: { width: 92, fontSize: 14, lineHeight: 20 },
    value: { flex: 1, fontSize: 15, lineHeight: 20, fontWeight: '500' },
    access: { fontSize: 14, lineHeight: 20, borderRadius: 10, padding: 10, overflow: 'hidden' },
});
