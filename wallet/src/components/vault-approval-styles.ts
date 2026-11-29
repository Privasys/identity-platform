// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/** The look of the vault approvals screen and its cards. */

import { StyleSheet } from 'react-native';

import type { Palette } from '@/components/Themed';
import { MONO } from '@/constants/fonts';

export const vaultApprovalStyles = (p: Palette) => StyleSheet.create({
    screen: { flex: 1, backgroundColor: p.screenBg },
    content: { padding: 16, paddingBottom: 40 },
    subtitle: { fontSize: 13, lineHeight: 19, color: p.textSecondary, marginBottom: 16 },
    spinner: { marginTop: 40 },
    emptyCard: {
        backgroundColor: p.card,
        borderRadius: 16,
        padding: 28,
        alignItems: 'center',
        gap: 10,
        shadowColor: '#000',
        shadowOffset: { width: 0, height: 2 },
        shadowOpacity: 0.06,
        shadowRadius: 8,
        elevation: 2,
    },
    emptyIcon: {
        width: 56,
        height: 56,
        borderRadius: 28,
        backgroundColor: 'rgba(52, 232, 158, 0.12)',
        alignItems: 'center',
        justifyContent: 'center',
    },
    emptyTitle: { fontSize: 16, fontWeight: '600', color: p.textPrimary },
    emptyBody: { fontSize: 13, lineHeight: 19, color: p.textSecondary, textAlign: 'center' },
    card: {
        backgroundColor: p.card,
        borderRadius: 16,
        padding: 16,
        marginBottom: 14,
        shadowColor: '#000',
        shadowOffset: { width: 0, height: 2 },
        shadowOpacity: 0.06,
        shadowRadius: 8,
        elevation: 2,
    },
    cardHighlighted: { borderWidth: 1, borderColor: p.green },
    batchRow: { flexDirection: 'row', alignItems: 'center', gap: 10 },
    batchRowText: { flex: 1, gap: 2 },
    subject: { fontSize: 17, fontWeight: '700', color: p.textPrimary, marginBottom: 4 },
    plain: { fontSize: 13, lineHeight: 19, color: p.textSecondary, marginBottom: 12 },
    linkValueWrap: { flexDirection: 'row', alignItems: 'center', gap: 5, flexShrink: 1 },
    linkValue: { fontSize: 14, fontWeight: '600', color: p.infoText, flexShrink: 1 },
    cardHeader: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        marginBottom: 14,
    },
    cardTitleWrap: { flexDirection: 'row', alignItems: 'center', gap: 8, flexShrink: 1 },
    cardIcon: {
        width: 28,
        height: 28,
        borderRadius: 8,
        backgroundColor: 'rgba(52, 232, 158, 0.12)',
        alignItems: 'center',
        justifyContent: 'center',
    },
    cardTitle: { fontSize: 15, fontWeight: '600', color: p.textPrimary, flexShrink: 1 },
    ttlPill: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 4,
        backgroundColor: 'rgba(52, 232, 158, 0.12)',
        paddingHorizontal: 8,
        paddingVertical: 3,
        borderRadius: 10,
    },
    ttlPillUrgent: { backgroundColor: p.warnBg },
    ttlText: { fontSize: 12, fontWeight: '600', color: p.infoText },
    ttlTextUrgent: { color: p.warnText },
    row: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, gap: 12 },
    label: { fontSize: 13, color: p.textSecondary },
    value: { fontSize: 14, fontWeight: '600', color: p.textPrimary, flexShrink: 1, textAlign: 'right' },
    mono: { fontSize: 12, color: p.textSecondary, fontFamily: 'monospace', flexShrink: 1, textAlign: 'right' },
    summaryBox: { backgroundColor: p.infoBg, borderRadius: 10, padding: 12, marginBottom: 12, gap: 4 },
    summaryLabel: { fontSize: 12, fontWeight: '600', color: p.infoText },
    summaryText: { fontSize: 14, color: p.textPrimary, lineHeight: 20 },
    cardActions: { marginTop: 8 },
    warnBox: { backgroundColor: p.dangerBg, borderRadius: 10, padding: 12, marginBottom: 12, gap: 6 },
    warnText: { fontSize: 14, lineHeight: 20, color: p.dangerText, fontWeight: '600' },
    warnMono: { fontSize: 11, color: p.dangerText, fontFamily: 'monospace' },
    // The rules a policy update installs: the preview text of the report
    // screen (connect.tsx previewText), kept to a height the card can hold.
    rulesScroll: { maxHeight: 220 },
    rulesText: { fontSize: 11, fontFamily: MONO, color: p.textPrimary, lineHeight: 16 },
    affirmRow: { flexDirection: 'row', justifyContent: 'center', gap: 8 },
});

export type VaultApprovalStyles = ReturnType<typeof vaultApprovalStyles>;
