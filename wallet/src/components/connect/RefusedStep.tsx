// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/** A request the wallet does not open: why, and what to do next. */

import { Pressable, StyleSheet, View as RNView } from 'react-native';
import { useTranslation } from 'react-i18next';

import { Text, usePalette } from '@/components/Themed';
import type { RefusalReason } from '@/services/sign-in-request';

const COPY: Record<RefusalReason, [title: string, body: string]> = {
    over: ['connect.requestOverTitle', 'connect.requestOverBody'],
    unavailable: ['connect.requestUnavailableTitle', 'connect.requestUnavailableBody'],
    relay: ['scp.untrustedTitle', 'connect.requestRelayBody'],
    untrusted: ['scp.untrustedTitle', 'scp.untrustedBody'],
    update: ['scp.updateTitle', 'scp.updateBody'],
    failed: ['scp.failedTitle', 'scp.failedBody'],
};

export function RefusedStep({
    reason,
    fromPush,
    onRetry,
    onScan,
    onClose,
}: {
    reason: RefusalReason;
    fromPush: boolean;
    onRetry: () => void;
    onScan: () => void;
    onClose: () => void;
}) {
    const { t } = useTranslation();
    const p = usePalette();
    const [title, body] = COPY[reason];
    const next =
        reason === 'unavailable'
            ? { label: t('common.retry'), run: onRetry }
            : reason === 'update' || fromPush
                ? null
                : { label: t('kyc.scanAgain'), run: onScan };
    return (
        <RNView style={styles.screen} testID="request-refused">
            <Text style={[styles.title, { color: p.textPrimary }]}>{t(title)}</Text>
            <Text style={[styles.body, { color: p.textSecondary }]}>{t(body)}</Text>
            {next ? (
                <Pressable style={[styles.button, { backgroundColor: p.approve }]} onPress={next.run} accessibilityRole="button">
                    <Text style={[styles.buttonText, { color: p.onGreen }]}>{next.label}</Text>
                </Pressable>
            ) : null}
            <Pressable style={styles.button} onPress={onClose} accessibilityRole="button">
                <Text style={[styles.buttonText, { color: p.textSecondary }]}>{t('scp.backToWallet')}</Text>
            </Pressable>
        </RNView>
    );
}

const styles = StyleSheet.create({
    screen: { flex: 1, justifyContent: 'center', padding: 24 },
    title: { fontSize: 20, fontWeight: '700', textAlign: 'center', marginBottom: 12 },
    body: { fontSize: 15, lineHeight: 22, textAlign: 'center', marginBottom: 28 },
    button: { borderRadius: 14, paddingVertical: 16, alignItems: 'center', marginBottom: 8 },
    buttonText: { fontSize: 17, fontWeight: '600' },
});
