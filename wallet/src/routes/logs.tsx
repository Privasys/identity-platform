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
import Constants from 'expo-constants';
import * as FileSystem from 'expo-file-system/legacy';
import { useRouter } from 'expo-router';
import * as Sharing from 'expo-sharing';
import { useState, useCallback, useMemo } from 'react';
import { Alert, Pressable, ScrollView, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { Text, View, usePalette, type Palette } from '@/components/Themed';
import { buildLogExport, clearLogs, formatLogs, getLogs } from '@/utils/logs';
import { MONO } from '@/constants/fonts';
import { useBandless } from '@/components/pane';
import { SubPageHeader } from '@/components/SubPageHeader';
import { makeInteropVector, showsInteropVector } from '@/services/interop-vector';

/** Preview and development builds only: never in a store build. */
const TEST_BUILD = showsInteropVector(((Constants.expoConfig?.extra ?? {}) as Record<string, string | undefined>).STAGE);

export default function LogsScreen() {
    const router = useRouter();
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
        Alert.alert('Copied', 'Logs copied to clipboard.');
    }, []);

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
                    dialogTitle: 'Export Wallet Logs',
                    UTI: 'public.plain-text',
                });
            } else {
                Alert.alert('Saved', `Logs written to ${path}`);
            }
        } catch (e: any) {
            Alert.alert('Export failed', e?.message ?? String(e));
        }
    }, []);

    // A test fixture for privasys.id's ML-DSA checks, copied to the clipboard
    // (too long for a log line). Test builds only; English, as the rest here.
    const onInterop = useCallback(async () => {
        try {
            const v = await makeInteropVector();
            await Clipboard.setStringAsync(JSON.stringify(v));
            Alert.alert('Copied', 'The ML-DSA test vector is on the clipboard.');
        } catch (e) {
            Alert.alert('No test vector', e instanceof Error ? e.message : String(e));
        }
    }, []);

    const onClear = useCallback(() => {
        Alert.alert('Clear logs?', 'This removes all captured log entries from memory.', [
            { text: 'Cancel', style: 'cancel' },
            {
                text: 'Clear',
                style: 'destructive',
                onPress: () => {
                    clearLogs();
                    setEntries(getLogs());
                },
            },
        ]);
    }, []);

    return (
        <RNView style={styles.screen}>
            {bandless ? (
                <SubPageHeader title="Logs" right={<Text style={{ color: p.textSecondary }}>{entries.length} entries</Text>} />
            ) : (
                <RNView style={[styles.header, { paddingTop: insets.top + 12 }]}>
                    <Pressable onPress={() => router.back()} style={styles.backButton} hitSlop={10}>
                        <Ionicons name="chevron-back" size={24} color="#FFFFFF" />
                    </Pressable>
                    <Text style={styles.headerTitle}>Logs</Text>
                    <Text style={styles.headerCount}>{entries.length} entries</Text>
                </RNView>
            )}

            <RNView style={styles.actionsRow}>
                <Pressable style={styles.actionButton} onPress={onCopy}>
                    <Ionicons name="copy-outline" size={16} color={p.textPrimary} />
                    <Text style={styles.actionText}>Copy</Text>
                </Pressable>
                <Pressable style={styles.actionButton} onPress={onExport}>
                    <Ionicons name="share-outline" size={16} color={p.textPrimary} />
                    <Text style={styles.actionText}>Export</Text>
                </Pressable>
                {TEST_BUILD && (
                    <Pressable style={styles.actionButton} onPress={onInterop}>
                        <Ionicons name="key-outline" size={16} color={p.textPrimary} />
                        <Text style={styles.actionText}>ML-DSA</Text>
                    </Pressable>
                )}
                <Pressable style={[styles.actionButton, styles.actionButtonDanger]} onPress={onClear}>
                    <Ionicons name="trash-outline" size={16} color={p.danger} />
                    <Text style={[styles.actionText, styles.actionTextDanger]}>Clear</Text>
                </Pressable>
            </RNView>

            <ScrollView
                style={styles.scroll}
                contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}
            >
                {entries.length === 0 ? (
                    <View style={styles.emptyCard}>
                        <Ionicons name="document-text-outline" size={32} color={p.textMuted} />
                        <Text style={styles.emptyText}>No log entries yet</Text>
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
    actionText: { fontSize: 14, fontWeight: '600', color: p.textPrimary },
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
