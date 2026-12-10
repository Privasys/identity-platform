// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The styles of Settings and its sub-pages (Security, About), in one place so
 * every page of it looks the same.
 */

import { StyleSheet } from 'react-native';

import { sectionTitleStyle } from '@/components/section-title';
import type { Palette } from '@/components/Themed';

export const makeSettingsStyles = (p: Palette) =>
    StyleSheet.create({
    screen: { flex: 1, backgroundColor: p.screenBg },
    header: {
        backgroundColor: p.green,
        paddingHorizontal: 24,
        paddingBottom: 24,
        borderBottomLeftRadius: 28,
        borderBottomRightRadius: 28
    },
    headerTitle: {
        fontSize: 28,
        fontWeight: '700',
        color: '#FFFFFF',
        letterSpacing: -0.5
    },
    scroll: { flex: 1 },
    content: { padding: 20, paddingTop: 16, paddingBottom: 40 },
    sectionTitle: { ...sectionTitleStyle(p), marginTop: 24, marginBottom: 6 },
    sectionDescription: {
        fontSize: 14,
        color: p.textSecondary,
        marginBottom: 14,
        lineHeight: 20
    },
    emptyCard: {
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: p.card,
        borderRadius: 12,
        padding: 24,
        gap: 8,
        marginBottom: 8
    },
    emptyText: { fontSize: 14, color: p.textMuted },

    optionsRow: {
        flexDirection: 'row',
        gap: 8,
        marginBottom: 12,
        backgroundColor: 'transparent'
    },
    optionButton: {
        flex: 1,
        paddingVertical: 10,
        borderRadius: 10,
        backgroundColor: p.card,
        alignItems: 'center',
        borderWidth: 1,
        borderColor: p.border
    },
    optionButtonActive: {
        backgroundColor: p.action,
        borderColor: p.action
    },
    optionText: { fontSize: 15, fontWeight: '500', color: p.textPrimary },
    optionTextActive: { color: '#fff' },

    credentialCard: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        backgroundColor: p.card,
        borderRadius: 12,
        padding: 16,
        marginBottom: 8
    },
    credentialInfo: { flex: 1, backgroundColor: 'transparent' },
    credentialRp: { fontSize: 15, fontWeight: '600', color: p.textPrimary, marginBottom: 2 },
    credentialMeta: { fontSize: 12, color: p.textSecondary },
    removeButton: { color: p.danger, fontSize: 14, fontWeight: '500' },

    buildInfoCard: {
        backgroundColor: p.cardAlt,
        borderRadius: 12,
        padding: 16,
        gap: 10
    },
    buildInfoRow: {
        flexDirection: 'row',
        justifyContent: 'space-between',
        backgroundColor: 'transparent'
    },
    buildInfoLabel: { fontSize: 14, color: p.textSecondary },
    buildInfoValue: { fontSize: 14, fontWeight: '600', color: p.textPrimary },
    buildInfoLink: { fontSize: 14, fontWeight: '600', color: p.blue },

    logsButton: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 12,
        backgroundColor: p.card,
        borderRadius: 12,
        paddingHorizontal: 14,
        paddingVertical: 14,
        marginBottom: 8,
    },
    // The separator carries the zone's name, centred: what follows removes things.
    dangerRule: { flexDirection: 'row', alignItems: 'center', gap: 12, marginTop: 32, marginBottom: 8 },
    dangerLine: { flex: 1, height: StyleSheet.hairlineWidth, backgroundColor: p.border },
    dangerTitle: { fontSize: 12, fontWeight: '700', letterSpacing: 1, textTransform: 'uppercase', color: p.danger },
    // The app's action button (the Done of the finished screens, task-styles).
    actionButton: { paddingVertical: 14, paddingHorizontal: 20, borderRadius: 14, alignItems: 'center', backgroundColor: p.action },
    actionButtonIdle: { opacity: 0.5 },
    actionButtonText: { fontSize: 16, fontWeight: '600', color: '#FFFFFF' },
    logsButtonText: { flex: 1, fontSize: 15, fontWeight: '500', color: p.textPrimary },
    // What a row is set to, before its chevron.
    rowValue: { fontSize: 14, color: p.textSecondary },
    toggleRow: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 12,
        backgroundColor: p.card,
        borderRadius: 12,
        paddingHorizontal: 14,
        paddingVertical: 12,
        marginBottom: 8,
    },
    toggleText: { flex: 1, backgroundColor: 'transparent' },
    toggleLabel: { fontSize: 15, fontWeight: '600', color: p.textPrimary },
    toggleHint: { fontSize: 12, color: p.textSecondary, marginTop: 2 },
    pushKeyHint: { marginTop: 8 },
    pushKeyStatus: { fontSize: 13, color: p.textSecondary, marginTop: 8, textAlign: 'center' },
});
