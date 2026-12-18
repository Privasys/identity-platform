// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The old device's side of adding a device, the other way round: it shows a
 * code for the new device to scan (services/device-invite). When the new
 * device answers, the holder goes on to the same screen as after scanning its
 * code (device-send): type the code the new device shows, Face ID, send.
 *
 * Opened only from Devices, "Add a device", which starts the window this
 * invite lives in. The holder can switch to scanning the new device's code
 * instead, in the same window.
 */

import { useRouter } from 'expo-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { QrCode } from '@/components/QrCode';
import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { useLargeScreen } from '@/hooks/useLargeScreen';
import { addDeviceStarted, endAddDevice, startAddDevice } from '@/services/add-device-intent';
import { DeviceError } from '@/services/device-flows';
import { closeInvite, inviteLink, openInvite, waitForInvite, type PairingInvite } from '@/services/device-invite';
import { isApprovalCancelled } from '@/services/holder';

type Phase = 'opening' | 'showing' | 'expired' | 'failed';

export default function DeviceInviteScreen() {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const insets = useSafeAreaInsets();
    const router = useRouter();
    const large = useLargeScreen();

    const [phase, setPhase] = useState<Phase>('opening');
    const [invite, setInvite] = useState<PairingInvite | null>(null);
    const [problem, setProblem] = useState('');
    const current = useRef<{ signal: { aborted: boolean }; invite: PairingInvite | null; answered: boolean }>({
        signal: { aborted: true },
        invite: null,
        answered: false,
    });

    const leave = useCallback(() => (router.canGoBack() ? router.back() : router.replace('/(tabs)')), [router]);

    // Stop waiting, and drop the invite on privasys.id unless it was answered.
    const stop = useCallback(() => {
        const c = current.current;
        c.signal.aborted = true;
        if (c.invite && !c.answered) void closeInvite(c.invite);
        c.invite = null;
    }, []);

    const start = useCallback(async () => {
        stop();
        const signal = { aborted: false };
        current.current = { signal, invite: null, answered: false };
        setPhase('opening');
        setProblem('');
        // A new code is the holder's choice on this screen: it starts the window again.
        if (!addDeviceStarted()) startAddDevice();
        try {
            const inv = await openInvite();
            if (signal.aborted) {
                void closeInvite(inv);
                return;
            }
            current.current.invite = inv;
            setInvite(inv);
            setPhase('showing');
            const link = await waitForInvite(inv, signal);
            if (signal.aborted) return;
            if (!link) {
                setPhase('expired');
                return;
            }
            current.current.answered = true;
            router.replace('/device-send');
        } catch (e: any) {
            if (signal.aborted) return;
            if (isApprovalCancelled(e)) {
                endAddDevice();
                leave();
                return;
            }
            if (e instanceof DeviceError && e.reason === 'expired') {
                setPhase('expired');
                return;
            }
            setProblem(e?.message ?? String(e));
            setPhase('failed');
        }
    }, [leave, router, stop]);

    useEffect(() => {
        void start();
        return stop;
    }, [start, stop]);

    const scanInstead = () => {
        stop();
        if (!addDeviceStarted()) startAddDevice();
        router.replace('/scan');
    };

    const cancel = () => {
        stop();
        endAddDevice();
        leave();
    };

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('devices.sendTitle')} />
            <ScrollView contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 32 }]}>
                {phase === 'opening' && <ActivityIndicator style={styles.spinner} color={p.blue} />}

                {phase === 'showing' && invite && (
                    <>
                        <Text style={styles.lede}>{t('devices.inviteLede')}</Text>
                        <RNView style={styles.qrWrap} testID="device-invite-qr">
                            <QrCode value={inviteLink(invite.invite)} size={large ? 320 : 240} />
                        </RNView>
                        <RNView style={styles.waiting}>
                            <ActivityIndicator color={p.textMuted} />
                            <Text style={styles.waitingText}>{t('devices.sendWaiting')}</Text>
                        </RNView>
                    </>
                )}

                {phase === 'expired' && <Text style={styles.lede}>{t('devices.addExpired')}</Text>}
                {phase === 'failed' && <Text style={styles.problem}>{t('devices.sendFailed', { reason: problem })}</Text>}
                {(phase === 'expired' || phase === 'failed') && (
                    <Pressable style={styles.primary} onPress={() => void start()} testID="device-invite-again">
                        <Text style={styles.primaryText}>{t('devices.addAgain')}</Text>
                    </Pressable>
                )}

                {phase !== 'opening' && (
                    <Pressable style={styles.plain} onPress={scanInstead} testID="device-invite-scan">
                        <Text style={styles.plainText}>{t('devices.inviteScanInstead')}</Text>
                    </Pressable>
                )}
                <Pressable style={styles.secondary} onPress={cancel} testID="device-invite-cancel">
                    <Text style={styles.secondaryText}>{t('common.cancel')}</Text>
                </Pressable>
            </ScrollView>
        </RNView>
    );
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        screen: { flex: 1, backgroundColor: p.screenBg },
        body: { padding: 24, paddingTop: 28 },
        spinner: { marginTop: 48 },
        lede: { fontSize: 15, lineHeight: 22, color: p.textSecondary },
        qrWrap: {
            marginTop: 24,
            alignSelf: 'center',
            padding: 16,
            backgroundColor: '#FFFFFF',
            borderRadius: 16,
        },
        waiting: { marginTop: 24, flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 10 },
        waitingText: { fontSize: 14, color: p.textMuted },
        problem: { marginTop: 12, fontSize: 15, lineHeight: 22, color: p.danger, textAlign: 'center' },
        primary: {
            marginTop: 24,
            backgroundColor: p.action,
            borderRadius: 14,
            paddingVertical: 16,
            paddingHorizontal: 20,
            alignItems: 'center',
        },
        primaryText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
        plain: { marginTop: 24, paddingVertical: 12, alignItems: 'center' },
        plainText: { color: p.action, fontSize: 15, fontWeight: '600' },
        secondary: { marginTop: 8, paddingVertical: 10, alignItems: 'center' },
        secondaryText: { color: p.textSecondary, fontSize: 15, fontWeight: '600' },
    });
