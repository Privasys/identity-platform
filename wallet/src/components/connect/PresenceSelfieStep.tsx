// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The fresh-presence selfie: taken in the flow, every time presence is
 * approved, and matched inside the enclave against the committed document
 * portrait. The holder may skip it; the relying party then sees the absence.
 */

import { useIsFocused } from '@react-navigation/native';
import { CameraView, type PermissionResponse } from 'expo-camera';
import { useMemo, useRef } from 'react';
import { Alert, Pressable, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { Text, usePalette, type Palette } from '@/components/Themed';

export function PresenceSelfieStep({
    appName,
    permission,
    requestPermission,
    onCaptured,
    onSkip,
}: {
    /** The app asking, as the IdP named it. */
    appName?: string;
    /**
     * The camera permission, read by the flow from its start so it is known
     * by the time this step shows.
     */
    permission: PermissionResponse | null;
    requestPermission: () => Promise<PermissionResponse>;
    /** The selfie, base64. A failure it throws is shown to the holder. */
    onCaptured: (selfieBase64: string) => Promise<void>;
    onSkip: () => void;
}) {
    const insets = useSafeAreaInsets();
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const cameraRef = useRef<CameraView>(null);
    // Only while the sign-in is the screen shown: a screen pushed over it
    // leaves it mounted, and a mounted camera keeps running.
    const focused = useIsFocused();

    const capture = async () => {
        try {
            if (permission && !permission.granted) {
                const res = await requestPermission();
                if (!res.granted) {
                    Alert.alert(
                        t('connect.cameraNeededTitle'),
                        t('connect.cameraNeededBody'),
                    );
                    return;
                }
            }
            const photo = await cameraRef.current?.takePictureAsync({
                base64: true,
                quality: 0.6,
            });
            if (!photo?.base64) throw new Error(t('connect.selfieCaptureFailed'));
            await onCaptured(photo.base64);
        } catch (e: any) {
            Alert.alert(t('connect.presenceCheck'), e?.message ?? t('connect.cameraError'));
        }
    };

    return (
        <RNView style={styles.selfieContainer}>
            {focused && <CameraView ref={cameraRef} style={styles.selfieCamera} facing="front" />}
            <RNView style={[styles.selfieOverlay, { paddingBottom: insets.bottom + 24 }]}>
                <Text style={styles.selfieTitle}>{t('connect.selfieTitle')}</Text>
                <Text style={styles.selfieText}>
                    {t('connect.selfieBody', {
                        app: appName || t('connect.thisService')
                    })}
                </Text>
                <Pressable style={styles.selfieCaptureButton} onPress={capture}>
                    <Text style={styles.selfieCaptureText}>{t('connect.takeSelfie')}</Text>
                </Pressable>
                <Pressable onPress={onSkip} hitSlop={8}>
                    <Text style={styles.selfieSkipText}>{t('connect.skipPresence')}</Text>
                </Pressable>
            </RNView>
        </RNView>
    );
}

const makeStyles = (p: Palette) => StyleSheet.create({
    selfieContainer: { flex: 1, backgroundColor: '#000' },
    selfieCamera: { flex: 1 },
    selfieOverlay: {
        position: 'absolute',
        left: 0,
        right: 0,
        bottom: 0,
        backgroundColor: 'rgba(0,0,0,0.72)',
        paddingHorizontal: 24,
        paddingTop: 20,
        gap: 12,
        alignItems: 'center'
    },
    selfieTitle: { fontSize: 20, fontWeight: '700', color: '#FFFFFF' },
    selfieText: { fontSize: 14, color: '#E5E7EB', textAlign: 'center', lineHeight: 20 },
    selfieCaptureButton: {
        backgroundColor: p.action,
        borderRadius: 12,
        paddingVertical: 14,
        paddingHorizontal: 48,
        alignSelf: 'stretch',
        alignItems: 'center'
    },
    selfieCaptureText: { fontSize: 16, fontWeight: '600', color: '#FFFFFF' },
    selfieSkipText: { fontSize: 14, color: '#9CA3AF', paddingVertical: 6 },
});
