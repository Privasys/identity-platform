// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A promote's network line: whether the new version is held to its egress
 * proxy (bound: services/vault-egress recomputed it against what the passkey
 * signs), and a warning when it drops a confinement a live version has.
 *
 * A new version with no network rules says so plainly, from the bound profile
 * alone, whether or not the key's current profiles were relayed (Security's
 * conditions, 2026-12-19): its line reads "Open". In plain text, not as a
 * warning: most apps have never had network rules, and a batch that painted
 * every one of them orange hid the one that matters.
 * Orange is kept for the two things the holder must look at: a value this
 * wallet does not know, and a version dropping rules a live one has.
 *
 * Shown on every promote, changed or not, but a host's own data key (shownEgress). The warning only ever adds: nothing
 * here says "unchanged" or anything else reassuring from the key's current
 * profiles, which are relayed and bound by nothing. A value this wallet does
 * not know is shown as not recognised, never as proxy only.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useTranslation } from 'react-i18next';
import { StyleSheet, View as RNView } from 'react-native';

import { Text, usePalette } from '@/components/Themed';
import type { PromoteEgress } from '@/services/vault-egress';

const MODE_KEY = {
    'proxy-only': 'vaultApprovals.networkProxyOnly',
    open: 'vaultApprovals.networkOpen',
    unrecognised: 'vaultApprovals.networkUnrecognised',
} as const;

export function PromoteEgressRows({
    egress,
    rowStyle,
    labelStyle,
    valueStyle,
}: {
    egress: PromoteEgress;
    rowStyle: object;
    labelStyle: object;
    valueStyle: object;
}) {
    const { t } = useTranslation();
    const p = usePalette();
    const warn = egress.mode === 'unrecognised';
    return (
        <>
            <RNView style={rowStyle} testID="promote-egress">
                <Text style={labelStyle}>{t('vaultApprovals.network')}</Text>
                <RNView style={local.value}>
                    {warn ? <Ionicons name="warning-outline" size={15} color={p.warnText} /> : null}
                    <Text style={[valueStyle, warn && { color: p.warnText }]}>{t(MODE_KEY[egress.mode])}</Text>
                </RNView>
            </RNView>
            {egress.drops ? (
                <RNView style={local.drops} testID="promote-egress-drops">
                    <Ionicons name="warning-outline" size={16} color={p.warnText} />
                    <Text style={[local.dropsText, { color: p.warnText }]}>{t('vaultApprovals.networkDropped')}</Text>
                </RNView>
            ) : null}
        </>
    );
}

const local = StyleSheet.create({
    value: { flexDirection: 'row', alignItems: 'center', gap: 4, flexShrink: 1 },
    drops: { flexDirection: 'row', alignItems: 'flex-start', gap: 6, marginTop: 6 },
    dropsText: { flex: 1, fontSize: 13, lineHeight: 18 },
});
