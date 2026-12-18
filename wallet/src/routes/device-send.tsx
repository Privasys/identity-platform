// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The sending device's side of adding a device, reached by scanning the QR
 * code the new device shows with the wallet's own scanner, after the holder
 * chose "Add a device" in Devices on this device. The code comes from the
 * scanner in memory (services/add-device-intent), never from this route's
 * parameters: reached any other way, a link from outside included, it sends
 * nothing and says where adding a device starts.
 *
 * It says what it will send and how: sealed on this device for the new one
 * only, and to a device the holder is holding. The holder types the code the
 * new device shows under its QR code: typed, not compared, as on the new
 * device. Continue asks for the holder's biometric and sends. It then shows
 * the six digits the holder types on the new device, with nothing to press:
 * it closes by itself once the new device has finished, and Close is always
 * there to leave sooner (services/device-flows).
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useRouter } from 'expo-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, TextInput, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { DeviceError, sendToNewPhone, waitForNewDevice, type SentTransfer } from '@/services/device-flows';
import { endAddDevice, scannedPairing } from '@/services/add-device-intent';
import { MAX_DEVICES } from '@/services/devices';
import { isApprovalCancelled } from '@/services/holder';
import { notify } from '@/stores/notice';

type Phase = 'ready' | 'sending' | 'sent' | 'failed';

/** What goes across, as the holder knows it (services/device-flows, Transfer). */
const ITEMS: { icon: keyof typeof Ionicons.glyphMap; key: string }[] = [
    { icon: 'person-outline', key: 'devices.sendItemDetails' },
    { icon: 'apps-outline', key: 'devices.sendItemSignIns' },
    { icon: 'key-outline', key: 'devices.sendItemPasskeys' },
    { icon: 'shield-checkmark-outline', key: 'devices.sendItemKeys' },
];

export default function DeviceSendScreen() {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const insets = useSafeAreaInsets();
    const router = useRouter();
    // The new device's code as the wallet's scanner read it, read once when
    // the screen opens: none when the holder did not start "Add a device"
    // here and scan it in the wallet, whatever opened this screen.
    const [link] = useState(() => scannedPairing());
    const started = link !== null;

    const [phase, setPhase] = useState<Phase>('ready');
    const [sent, setSent] = useState<SentTransfer | null>(null);
    const [problem, setProblem] = useState('');
    const [check, setCheck] = useState('');
    const [checkWrong, setCheckWrong] = useState(false);
    const watching = useRef({ aborted: false });

    const leave = () => (router.canGoBack() ? router.back() : router.replace('/(tabs)'));
    const cancel = () => {
        endAddDevice();
        leave();
    };

    // Sent: close by itself once the new device has finished.
    useEffect(() => {
        if (!sent) return;
        const signal = { aborted: false };
        watching.current = signal;
        void waitForNewDevice(sent, signal).then((name) => {
            if (signal.aborted || !name) return;
            notify(t('devices.sendReadyTitle'), t('devices.sendReadyBody', { name }));
            router.replace('/(tabs)');
        });
        return () => {
            signal.aborted = true;
        };
    }, [sent, router, t]);

    const send = async () => {
        if (!link) return;
        setPhase('sending');
        setProblem('');
        try {
            setSent(await sendToNewPhone(link, check, t('devices.sendTitle')));
            setPhase('sent');
        } catch (e: any) {
            // Face ID dismissed: nothing was sent; Continue is offered again.
            if (isApprovalCancelled(e)) {
                setPhase('ready');
                return;
            }
            const reason = e instanceof DeviceError ? e.reason : '';
            if (reason === 'check') {
                setCheckWrong(true);
                setProblem(t('devices.sendCheckWrong'));
                setPhase('ready');
                return;
            }
            setProblem(
                reason === 'not-started'
                    ? t('devices.sendNotStarted')
                    : reason === 'limit'
                    ? t('devices.sendLimit', { max: MAX_DEVICES })
                    : reason === 'expired'
                      ? t('devices.sendExpired')
                      : reason === 'used'
                        ? t('devices.sendUsed')
                        : t('devices.sendFailed', { reason: e?.message ?? String(e) }),
            );
            setPhase('failed');
        }
    };

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('devices.sendTitle')} />
            {/* The number pad has no return key: the screen moves up with the
                keyboard, and a tap on the button counts while it is open. */}
            <KeyboardAvoidingView style={styles.fill} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
            <ScrollView
                contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 32 }]}
                keyboardShouldPersistTaps="handled"
            >
                {!started ? (
                    <RNView testID="device-send-not-started">
                        <Text style={styles.lede}>{t('devices.sendNotStarted')}</Text>
                        <Pressable style={styles.plainButton} onPress={leave} testID="device-send-close">
                            <Text style={styles.plainButtonText}>{t('common.close')}</Text>
                        </Pressable>
                    </RNView>
                ) : phase === 'sent' && sent ? (
                    <RNView style={styles.center}>
                        <Text style={styles.title}>{t('devices.sendCodeTitle')}</Text>
                        <RNView style={styles.codeCard}>
                            <Text style={styles.code} accessibilityLabel={sent.code}>
                                {sent.code}
                            </Text>
                        </RNView>
                        <Text style={[styles.lede, styles.centred]}>{t('devices.sendCodeBody')}</Text>
                        <RNView style={styles.waiting}>
                            <ActivityIndicator color={p.textMuted} />
                            <Text style={styles.waitingText}>{t('devices.sendWaiting')}</Text>
                        </RNView>
                        <Pressable style={[styles.plainButton, styles.stretch]} onPress={leave} testID="device-send-close">
                            <Text style={styles.plainButtonText}>{t('common.close')}</Text>
                        </Pressable>
                    </RNView>
                ) : (
                    <>
                        <Text style={styles.lede}>{t('devices.sendLede')}</Text>
                        <RNView style={styles.card}>
                            {ITEMS.map((it) => (
                                <RNView key={it.key} style={styles.item}>
                                    <RNView style={styles.itemIcon}>
                                        <Ionicons name={it.icon} size={16} color={p.action} />
                                    </RNView>
                                    <Text style={styles.itemText}>{t(it.key)}</Text>
                                </RNView>
                            ))}
                        </RNView>
                        <RNView style={styles.note}>
                            <Ionicons name="lock-closed" size={16} color={p.textSecondary} />
                            <Text style={styles.noteText}>{t('devices.sendSealed')}</Text>
                        </RNView>
                        <RNView style={styles.note}>
                            <Ionicons name="alert-circle" size={16} color={p.textSecondary} />
                            <Text style={styles.noteText}>{t('devices.sendOnlyYours')}</Text>
                        </RNView>
                        <Text style={styles.checkLabel}>{t('devices.sendCheckLabel')}</Text>
                        <TextInput
                            style={[styles.codeInput, checkWrong && styles.codeInputWrong]}
                            value={check}
                            onChangeText={(v) => {
                                setCheck(v.replace(/[^\d ]/g, '').slice(0, 7));
                                setProblem('');
                                setCheckWrong(false);
                            }}
                            keyboardType="number-pad"
                            maxLength={7}
                            placeholder="000 000"
                            placeholderTextColor={p.textMuted}
                            accessibilityLabel={t('devices.sendCheckLabel')}
                            testID="device-send-check"
                        />
                        {problem ? <Text style={styles.problem}>{problem}</Text> : null}
                        <Pressable
                            style={[styles.primary, (phase === 'sending' || check.replace(/\D/g, '').length !== 6) && styles.disabled]}
                            disabled={phase === 'sending' || !link || check.replace(/\D/g, '').length !== 6}
                            onPress={() => void send()}
                            testID="device-send-continue"
                        >
                            {phase === 'sending' ? (
                                <ActivityIndicator color="#FFFFFF" />
                            ) : (
                                <Text style={styles.primaryText}>{t('devices.sendConfirm')}</Text>
                            )}
                        </Pressable>
                        <Pressable style={styles.secondary} onPress={cancel}>
                            <Text style={styles.secondaryText}>{t('common.cancel')}</Text>
                        </Pressable>
                    </>
                )}
            </ScrollView>
            </KeyboardAvoidingView>
        </RNView>
    );
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        screen: { flex: 1, backgroundColor: p.screenBg },
        fill: { flex: 1 },
        body: { padding: 24, paddingTop: 28 },
        center: { alignItems: 'center' },
        title: { fontSize: 22, fontWeight: '700', color: p.textPrimary, marginBottom: 8, textAlign: 'center' },
        lede: { fontSize: 15, lineHeight: 22, color: p.textSecondary },
        centred: { textAlign: 'center' },
        card: { marginTop: 16, padding: 16, gap: 12, borderRadius: 14, backgroundColor: p.card },
        item: { flexDirection: 'row', alignItems: 'center', gap: 12 },
        itemIcon: {
            width: 30,
            height: 30,
            borderRadius: 8,
            backgroundColor: `${p.action}14`,
            alignItems: 'center',
            justifyContent: 'center',
        },
        itemText: { flex: 1, fontSize: 15, color: p.textPrimary },
        note: { marginTop: 14, flexDirection: 'row', gap: 10, alignItems: 'flex-start', paddingHorizontal: 4 },
        noteText: { flex: 1, fontSize: 14, lineHeight: 20, color: p.textSecondary },
        codeCard: { marginVertical: 20, paddingVertical: 16, paddingHorizontal: 28, borderRadius: 14, backgroundColor: p.card },
        code: {
            fontSize: 40,
            fontWeight: '700',
            letterSpacing: 6,
            textAlign: 'center',
            color: p.textPrimary,
            fontVariant: ['tabular-nums'],
        },
        waiting: { marginTop: 24, flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 10 },
        waitingText: { fontSize: 14, color: p.textMuted },
        problem: { marginTop: 16, fontSize: 14, lineHeight: 20, color: p.danger },
        checkLabel: { marginTop: 24, fontSize: 15, lineHeight: 22, color: p.textPrimary, fontWeight: '600' },
        codeInput: {
            marginTop: 12,
            alignSelf: 'center',
            minWidth: 240,
            paddingVertical: 14,
            paddingHorizontal: 20,
            borderRadius: 14,
            borderWidth: 1.5,
            borderColor: p.border,
            backgroundColor: p.card,
            fontSize: 34,
            fontWeight: '700',
            letterSpacing: 6,
            textAlign: 'center',
            color: p.textPrimary,
            fontVariant: ['tabular-nums'],
        },
        codeInputWrong: { borderColor: p.danger },
        primary: {
            marginTop: 24,
            backgroundColor: p.action,
            borderRadius: 14,
            paddingVertical: 16,
            paddingHorizontal: 20,
            alignItems: 'center',
        },
        primaryText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
        disabled: { opacity: 0.5 },
        plainButton: {
            marginTop: 24,
            backgroundColor: p.card,
            borderRadius: 14,
            paddingVertical: 16,
            alignItems: 'center',
        },
        plainButtonText: { color: p.textPrimary, fontSize: 16, fontWeight: '600' },
        secondary: { marginTop: 14, paddingVertical: 10, alignItems: 'center' },
        secondaryText: { color: p.blue, fontSize: 15, fontWeight: '600' },
        stretch: { alignSelf: 'stretch' },
    });
