// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * After a phrase recovery, the holder's old phones are shut out of every
 * account (services/device-flows, secureAfterRecovery). This card says which
 * phones, how far it has gone, and then either that they are out or how many
 * accounts are still open to them, with a retry. The wallet also tries again
 * at every start, so the card never asks for anything but patience.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useEffect, useMemo, useState } from 'react';
import { ActivityIndicator, Pressable, StyleSheet, View as RNView } from 'react-native';
import { useTranslation } from 'react-i18next';

import { Text, usePalette, type Palette } from '@/components/Themed';
import {
    dismissSecuring,
    getSecuringState,
    onSecuringState,
    runPendingSecure,
    type SecuringState,
} from '@/services/device-flows';

export function SecuringBanner() {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const [state, setState] = useState<SecuringState>(getSecuringState);

    useEffect(() => onSecuringState(setState), []);

    if (state.phase === 'idle') return null;

    const running = state.phase === 'running';
    const open = state.phase === 'open';
    const colour = open ? p.danger : running ? p.action : p.successBorder;

    return (
        <RNView style={[styles.banner, { borderColor: colour }]} testID="securing-banner" accessibilityRole="alert">
            <RNView style={styles.head}>
                {running ? (
                    <ActivityIndicator size="small" color={colour} />
                ) : (
                    <Ionicons name={open ? 'warning-outline' : 'shield-checkmark-outline'} size={20} color={colour} />
                )}
                <Text style={styles.title}>
                    {running ? t('devices.securingTitle') : open ? t('devices.securingOpenTitle') : t('devices.securingDoneTitle')}
                </Text>
            </RNView>
            {state.phones.length > 0 ? (
                <Text style={styles.body}>{t('devices.securingPhones', { phones: state.phones.join(', ') })}</Text>
            ) : null}
            {running && state.total > 0 ? (
                <Text style={styles.body}>{t('devices.securingProgress', { done: state.done, total: state.total })}</Text>
            ) : null}
            {open ? <Text style={styles.body}>{t('devices.securingOpenBody', { n: state.failed })}</Text> : null}
            {state.phase === 'done' ? <Text style={styles.body}>{t('devices.securingDoneBody')}</Text> : null}
            {open ? (
                <Pressable style={styles.button} onPress={() => void runPendingSecure()} testID="securing-retry">
                    <Text style={styles.buttonText}>{t('common.retry')}</Text>
                </Pressable>
            ) : null}
            {state.phase === 'done' ? (
                <Pressable style={styles.quiet} onPress={dismissSecuring} testID="securing-dismiss">
                    <Text style={styles.quietText}>{t('common.ok')}</Text>
                </Pressable>
            ) : null}
        </RNView>
    );
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        banner: {
            backgroundColor: p.card,
            borderRadius: 14,
            borderWidth: 1,
            padding: 16,
            gap: 8,
            marginBottom: 16,
        },
        head: { flexDirection: 'row', alignItems: 'center', gap: 8 },
        title: { flex: 1, fontSize: 15, fontWeight: '700', color: p.textPrimary },
        body: { fontSize: 13.5, lineHeight: 19, color: p.textSecondary },
        button: { marginTop: 4, paddingVertical: 12, borderRadius: 12, alignItems: 'center', backgroundColor: p.action },
        buttonText: { fontSize: 15, fontWeight: '600', color: '#FFFFFF' },
        quiet: { marginTop: 4, paddingVertical: 12, borderRadius: 12, alignItems: 'center', backgroundColor: p.buttonNeutral },
        quietText: { fontSize: 15, fontWeight: '600', color: p.textPrimary },
    });
