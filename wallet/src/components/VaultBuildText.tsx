// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A build that can use a key, as a line on a vault approval's card: its code
 * and machine, its network rules (OID 5.3) when a build in view names them,
 * and any other required field that tells it apart from another build. Two
 * builds with the same code and image that differ only in their network rules
 * read differently here (Security's conditions, 2026-12-19). Network rules the
 * wallet does not know are a warning, never neutral.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { StyleSheet, View as RNView } from 'react-native';

import { Text, usePalette } from '@/components/Themed';
import type { BuildView } from '@/services/vault-policy-view';

const MODE_KEY = {
    'proxy-only': 'vaultApprovals.networkProxyOnly',
    open: 'vaultApprovals.networkOpen',
    unrecognised: 'vaultApprovals.networkUnrecognised',
} as const;

/** One build in a line: "<code> · <machine> · Network: Proxy only sha256:<16 hex> · Other requirement: <oid>". */
export function buildText(b: BuildView, t: TFunction): string {
    const parts = [b.label];
    if (b.network) {
        const mode = t(MODE_KEY[b.network.mode]);
        const proxy = b.network.mode === 'proxy-only' && b.network.proxy ? ` sha256:${b.network.proxy.slice(0, 16)}` : '';
        parts.push(`${t('vaultApprovals.network')}: ${mode}${proxy}`);
    }
    for (const oid of b.others) parts.push(t('vaultApprovals.policyBuildOtherRequirement', { oid }));
    return parts.join(' · ');
}

/** A build whose network rules the wallet does not know: shown as a warning. */
export const buildWarns = (b: BuildView): boolean => b.network?.mode === 'unrecognised';

/**
 * Builds as lines, each its own Text, `line` putting it in its sentence
 * ("Removed: …"). A build with network rules the wallet does not know is
 * marked and coloured as a warning.
 */
export function BuildLines({
    builds,
    line,
    style,
    testID,
    align = 'end',
}: {
    builds: BuildView[];
    line: (text: string) => string;
    style: object;
    testID?: string;
    /** Where the lines sit: at the end of a card row, or at the start of a batch line. */
    align?: 'start' | 'end';
}) {
    const p = usePalette();
    const { t } = useTranslation();
    return (
        <RNView style={local.lines} testID={testID}>
            {builds.map((b, i) => {
                const warn = buildWarns(b);
                return (
                    <RNView key={i} style={[local.line, { justifyContent: align === 'end' ? 'flex-end' : 'flex-start' }]}>
                        {warn ? <Ionicons name="warning-outline" size={14} color={p.warnText} testID="vault-build-warn" /> : null}
                        <Text style={[style, local.text, warn && { color: p.warnText }]} selectable>
                            {line(buildText(b, t))}
                        </Text>
                    </RNView>
                );
            })}
        </RNView>
    );
}

const local = StyleSheet.create({
    lines: { flexShrink: 1, gap: 2 },
    line: { flexDirection: 'row', alignItems: 'flex-start', gap: 4 },
    text: { flexShrink: 1 },
});
