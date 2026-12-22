// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Logs viewer — surfaces the in-memory ring buffer captured by
 * {@link installLogCapture}. Exposes Copy and Export-to-File actions
 * so users on platforms without a system Console (notably iOS users
 * on Windows) can hand-share logs when reporting issues.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import * as Clipboard from 'expo-clipboard';
import * as FileSystem from 'expo-file-system/legacy';
import { useRouter } from 'expo-router';
import * as Sharing from 'expo-sharing';
import { useState, useCallback, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Pressable, ScrollView, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { Text, View, usePalette, type Palette } from '@/components/Themed';
import { buildLogExport, clearLogs, formatLogs, getLogs } from '@/utils/logs';
import { MONO } from '@/constants/fonts';
import { useBandless } from '@/components/pane';
import { SubPageHeader } from '@/components/SubPageHeader';

export default function LogsScreen() {
    const router = useRouter();
    const { t } = useTranslation();
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const bandless = useBandless();
    const styles = useMemo(() => makeStyles(p), [p]);
    // In state, not read on each render: the React Compiler keeps a plain
    // getLogs() call's first result, so a cleared log stayed on screen.
    const [entries, setEntries] = useState(() => getLogs());
    const text = formatLogs(entries);

    const onCopy = useCallback(async () => {
        await Clipboard.setStringAsync(buildLogExport());
        Alert.alert(t('common.copied'), t('logs.copiedBody'));
    }, [t]);

    const onExport = useCallback(async () => {
        try {
            const filename = `privasys-wallet-logs-${Date.now()}.txt`;
            const path = `${FileSystem.cacheDirectory}${filename}`;
            await FileSystem.writeAsStringAsync(path, buildLogExport(), {
                encoding: FileSystem.EncodingType.UTF8,
            });
            if (await Sharing.isAvailableAsync()) {
                await Sharing.shareAsync(path, {
                    mimeType: 'text/plain',
                    dialogTitle: t('logs.exportDialog'),
                    UTI: 'public.plain-text',
                });
            } else {
                Alert.alert(t('logs.saved'), t('logs.savedBody', { path }));
            }
        } catch (e: any) {
            Alert.alert(t('logs.exportFailed'), e?.message ?? String(e));
        }
    }, [t]);

    const onClear = useCallback(() => {
        Alert.alert(t('logs.clearTitle'), t('logs.clearBody'), [
            { text: t('common.cancel'), style: 'cancel' },
            {
                text: t('logs.clear'),
                style: 'destructive',
                onPress: () => {
                    clearLogs();
                    setEntries(getLogs());
                },
            },
        ]);
    }, [t]);

    return (
        <RNView style={styles.screen}>
            {bandless ? (
                // The count goes under the buttons: on a large screen the
                // header's right-hand corner can sit under the status bar
                // (iPhone Duo's inner display).
                <SubPageHeader title={t('settings.logsTitle')} />
            ) : (
                <RNView style={[styles.header, { paddingTop: insets.top + 12 }]}>
                    <Pressable onPress={() => router.back()} style={styles.backButton} hitSlop={10}>
                        <Ionicons name="chevron-back" size={24} color="#FFFFFF" />
                    </Pressable>
                    <Text style={styles.headerTitle}>{t('settings.logsTitle')}</Text>
                    <Text style={styles.headerCount}>{t('logs.entries', { count: entries.length })}</Text>
                </RNView>
            )}

            <RNView style={styles.actionsRow}>
                <Pressable style={styles.actionButton} onPress={onCopy}>
                    <Ionicons name="copy-outline" size={16} color={p.textPrimary} />
                    <Text style={styles.actionText} numberOfLines={1} adjustsFontSizeToFit minimumFontScale={0.75}>
                        {t('common.copy')}
                    </Text>
                </Pressable>
                <Pressable style={styles.actionButton} onPress={onExport}>
                    <Ionicons name="share-outline" size={16} color={p.textPrimary} />
                    <Text style={styles.actionText} numberOfLines={1} adjustsFontSizeToFit minimumFontScale={0.75}>
                        {t('logs.export')}
                    </Text>
                </Pressable>
                <Pressable style={[styles.actionButton, styles.actionButtonDanger]} onPress={onClear}>
                    <Ionicons name="trash-outline" size={16} color={p.danger} />
                    <Text style={[styles.actionText, styles.actionTextDanger]} numberOfLines={1} adjustsFontSizeToFit minimumFontScale={0.75}>
                        {t('logs.clear')}
                    </Text>
                </Pressable>
            </RNView>
            {bandless && <Text style={[styles.bandlessCount, { color: p.textSecondary }]}>{t('logs.entries', { count: entries.length })}</Text>}

            <ScrollView
                style={styles.scroll}
                contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}
            >
                {entries.length === 0 ? (
                    <View style={styles.emptyCard}>
                        <Ionicons name="document-text-outline" size={32} color={p.textMuted} />
                        <Text style={styles.emptyText}>{t('logs.empty')}</Text>
                    </View>
                ) : (
                    <Text style={styles.logText} selectable>
                        {text}
                    </Text>
                )}
            </ScrollView>
        </RNView>
    );
}

const makeStyles = (p: Palette) => StyleSheet.create({
    screen: { flex: 1, backgroundColor: p.screenBg },
    header: {
        backgroundColor: p.green,
        paddingHorizontal: 24,
        paddingBottom: 20,
        borderBottomLeftRadius: 28,
        borderBottomRightRadius: 28,
    },
    backButton: { marginBottom: 8 },
    headerTitle: { fontSize: 28, fontWeight: '700', color: '#FFFFFF', letterSpacing: -0.5 },
    headerCount: { fontSize: 13, color: '#FFFFFFCC', marginTop: 4 },
    bandlessCount: { fontSize: 13, paddingHorizontal: 20, paddingBottom: 4 },
    actionsRow: {
        flexDirection: 'row',
        gap: 8,
        paddingHorizontal: 20,
        paddingVertical: 12,
    },
    actionButton: {
        flex: 1,
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 6,
        paddingVertical: 10,
        borderRadius: 10,
        backgroundColor: p.card,
        borderWidth: 1,
        borderColor: p.border,
    },
    actionButtonDanger: { borderColor: p.dangerBorder },
    actionText: { fontSize: 14, fontWeight: '600', color: p.textPrimary, flexShrink: 1 },
    actionTextDanger: { color: p.danger },
    scroll: { flex: 1 },
    content: { padding: 16, paddingBottom: 40 },
    emptyCard: {
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: p.card,
        borderRadius: 12,
        padding: 32,
        gap: 8,
    },
    emptyText: { fontSize: 14, color: p.textMuted },
    logText: {
        fontSize: 11,
        fontFamily: MONO,
        color: p.textPrimary,
        lineHeight: 16,
    },
});
