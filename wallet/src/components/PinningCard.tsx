// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pinning is the default: a new wallet starts its holder record with its
 * first recovery phrase. A wallet that has none yet (it was set up before, or
 * a phone had not published its keys then) is offered it here, on Home, until
 * it is on. The card opens Devices, where pinning is turned on and every phone
 * is enrolled.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useMemo, useState } from 'react';
import { Pressable, StyleSheet, View as RNView } from 'react-native';
import { useTranslation } from 'react-i18next';

import { Text, usePalette, type Palette } from '@/components/Themed';
import { pinnedHolder } from '@/services/holder';
import { useProfileStore } from '@/stores/profile';

export function PinningCard() {
    const { t } = useTranslation();
    const router = useRouter();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const hasProfile = useProfileStore((s) => !!s.profile?.pairwiseSeed);
    const [off, setOff] = useState(false);

    useFocusEffect(
        useCallback(() => {
            let live = true;
            if (!hasProfile) {
                setOff(false);
                return;
            }
            void pinnedHolder()
                .then((h) => live && setOff(h === null))
                .catch(() => live && setOff(false));
            return () => {
                live = false;
            };
        }, [hasProfile]),
    );

    if (!off) return null;

    return (
        <Pressable
            style={styles.card}
            onPress={() => router.push('/devices')}
            accessibilityRole="button"
            testID="pinning-card"
        >
            <RNView style={styles.head}>
                <Ionicons name="finger-print-outline" size={20} color={p.action} />
                <Text style={styles.title}>{t('devices.pinTitle')}</Text>
            </RNView>
            <Text style={styles.body}>{t('devices.pinBody')}</Text>
            <Text style={styles.link}>{t('devices.pinAction')}</Text>
        </Pressable>
    );
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        card: {
            backgroundColor: p.card,
            borderRadius: 14,
            borderWidth: 1,
            borderColor: p.border,
            padding: 16,
            gap: 8,
            marginBottom: 16,
        },
        head: { flexDirection: 'row', alignItems: 'center', gap: 8 },
        title: { flex: 1, fontSize: 15, fontWeight: '700', color: p.textPrimary },
        body: { fontSize: 13.5, lineHeight: 19, color: p.textSecondary },
        link: { fontSize: 14, fontWeight: '600', color: p.action, paddingTop: 4 },
    });
