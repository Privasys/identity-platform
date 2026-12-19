// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The new device's side of adding a device: show a QR code for the holder's
 * other device to scan, wait for what it sends, ask the holder to type the six
 * digits that device shows, then become the same wallet and say it is ready
 * (services/device-flows).
 *
 * Or the other way round: the holder's other device shows a code and this one
 * scans it (services/device-invite). This device then posts its pairing link
 * there, and shows its own code only once privasys.id took the post: a used
 * or expired invite shows an error and no code, so nothing correct can be
 * typed on the other device for someone else's link.
 *
 * Typing rather than comparing: what arrived opens with this device's key, so
 * only this device can read it; the code shows it came from the holder's own
 * device and not from someone who saw the QR code. People tap "they match"
 * without looking; nobody types a code they have not read.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useIsFocused } from '@react-navigation/native';
import { CameraView, useCameraPermissions, type BarcodeScanningResult } from 'expo-camera';
import { useRouter } from 'expo-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, TextInput, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { QrCode } from '@/components/QrCode';
import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, usePalette, type Palette } from '@/components/Themed';
import {
    installTransfer,
    closePairing,
    openPairing,
    waitForTransfer,
    DeviceError,
    type InstallProgress,
    type PairingSession,
    type ReceivedTransfer,
} from '@/services/device-flows';
import { answerInvite, parseInviteLink } from '@/services/device-invite';
import { pairingCheckCode, pairingLink, sameCode } from '@/services/devices';
import { useLargeScreen } from '@/hooks/useLargeScreen';

// showing: this device's QR code and code, for the other device to scan.
// scanning: the camera, for the other device's code. answered: this device's
// link was taken there, so its code shows (and only then). scanFailed: it was
// not, and no code shows.
type Phase = 'opening' | 'showing' | 'scanning' | 'answered' | 'scanFailed' | 'expired' | 'enter' | 'installing' | 'done' | 'failed';
type Mode = 'show' | 'scan';

export default function DeviceAddScreen() {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const insets = useSafeAreaInsets();
    const router = useRouter();
    const focused = useIsFocused();

    const [phase, setPhase] = useState<Phase>('opening');
    const [session, setSession] = useState<PairingSession | null>(null);
    const [received, setReceived] = useState<ReceivedTransfer | null>(null);
    const [progress, setProgress] = useState<InstallProgress | null>(null);
    const [problem, setProblem] = useState('');
    const [typed, setTyped] = useState('');
    const [wrong, setWrong] = useState(false);
    const large = useLargeScreen();
    const abort = useRef({ aborted: false });
    const [permission, requestPermission] = useCameraPermissions();
    // One scan at a time: the camera reports the same code many times a second.
    const answering = useRef(false);

    const start = useCallback(async (mode: Mode = 'show') => {
        abort.current.aborted = true;
        const signal = { aborted: false };
        abort.current = signal;
        answering.current = false;
        setPhase('opening');
        setProblem('');
        try {
            // Scanning the other device's code: version 2, which every device
            // that can show one reads, and the only one privasys.id passes on.
            const s = await openPairing(mode === 'scan' ? 2 : undefined);
            if (signal.aborted) {
                closePairing(s);
                return;
            }
            setSession(s);
            setPhase(mode === 'scan' ? 'scanning' : 'showing');
            const r = await waitForTransfer(s, signal);
            if (signal.aborted) return;
            setReceived(r);
            setTyped('');
            setWrong(false);
            setPhase('enter');
        } catch (e: any) {
            if (signal.aborted) return;
            if (e?.reason === 'expired') {
                setPhase('expired');
            } else {
                setProblem(e?.message ?? String(e));
                setPhase('failed');
            }
        }
    }, []);

    useEffect(() => {
        if (phase === 'scanning' && permission && !permission.granted && permission.canAskAgain) void requestPermission();
    }, [phase, permission, requestPermission]);

    const onScanned = async (result: BarcodeScanningResult) => {
        if (answering.current || !session) return;
        const invite = parseInviteLink(result.data);
        if (!invite) return; // not the other device's code: keep looking
        answering.current = true;
        const signal = abort.current;
        try {
            await answerInvite(invite, pairingLink(session.slot, session.publicKey, session.holderKeys, session.version));
            if (!signal.aborted) setPhase('answered');
        } catch (e: any) {
            if (signal.aborted) return;
            const reason = e instanceof DeviceError ? e.reason : '';
            setProblem(
                reason === 'used'
                    ? t('devices.addInviteUsed')
                    : reason === 'expired'
                      ? t('devices.addInviteExpired')
                      : t('devices.addFailed', { reason: e?.message ?? String(e) }),
            );
            setPhase('scanFailed');
        }
    };

    useEffect(() => {
        void start();
        return () => {
            abort.current.aborted = true;
        };
    }, [start]);

    const install = async () => {
        if (!received) return;
        // A wrong code installs nothing: what arrived may not be the holder's.
        if (!sameCode(typed, received.code)) {
            setWrong(true);
            return;
        }
        setPhase('installing');
        try {
            const r = await installTransfer(received, setProgress);
            setProgress(r);
            setPhase('done');
        } catch (e: any) {
            setProblem(e?.message ?? String(e));
            setPhase('failed');
        }
    };

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('devices.addTitle')} />
            {/* The number pad has no return key: the screen moves up with the
                keyboard, and a tap on the button counts while it is open. */}
            <KeyboardAvoidingView style={styles.fill} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
            <ScrollView
                contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 32 }]}
                keyboardShouldPersistTaps="handled"
            >
                {phase === 'opening' && <ActivityIndicator style={styles.spinner} color={p.blue} />}

                {phase === 'showing' && session && (
                    <>
                        <Text style={styles.lede}>{t('devices.addLede')}</Text>
                        <RNView style={styles.qrWrap}>
                            <QrCode value={pairingLink(session.slot, session.publicKey, session.holderKeys, session.version)} size={large ? 320 : 240} />
                        </RNView>
                        {/* Typed on the other device before it sends anything. */}
                        <Text style={[styles.lede, styles.checkLabel]}>{t('devices.addCheck')}</Text>
                        <Text
                            style={styles.checkCode}
                            accessibilityLabel={pairingCheckCode(pairingLink(session.slot, session.publicKey, session.holderKeys, session.version))}
                            testID="device-add-check"
                        >
                            {pairingCheckCode(pairingLink(session.slot, session.publicKey, session.holderKeys, session.version))}
                        </Text>
                        <RNView style={styles.waiting}>
                            <ActivityIndicator color={p.textMuted} />
                            <Text style={styles.waitingText}>{t('devices.addWaiting')}</Text>
                        </RNView>
                        <Pressable style={styles.plain} onPress={() => void start('scan')} testID="device-add-scan">
                            <Text style={styles.plainText}>{t('devices.addScanInstead')}</Text>
                        </Pressable>
                    </>
                )}

                {phase === 'scanning' && session && (
                    <>
                        <Text style={styles.lede}>{t('devices.addScanLede')}</Text>
                        {permission?.granted ? (
                            <RNView style={styles.cameraWrap}>
                                {/* Only while this screen is shown: a mounted camera keeps running. */}
                                {focused && <CameraView
                                    style={styles.camera}
                                    facing="back"
                                    autofocus="on"
                                    onBarcodeScanned={(r) => void onScanned(r)}
                                    barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
                                />}
                            </RNView>
                        ) : permission ? (
                            <Text style={[styles.lede, styles.spaced]}>{t('devices.addCameraDenied')}</Text>
                        ) : null}
                        <Pressable style={styles.plain} onPress={() => void start('show')} testID="device-add-show">
                            <Text style={styles.plainText}>{t('devices.addShowInstead')}</Text>
                        </Pressable>
                    </>
                )}

                {/* Only once privasys.id took this device's link: the code the
                    other device asks for. */}
                {phase === 'answered' && session && (
                    <>
                        <Text style={[styles.lede, styles.checkLabel]}>{t('devices.addCheck')}</Text>
                        <Text style={styles.checkCode} testID="device-add-check">
                            {pairingCheckCode(pairingLink(session.slot, session.publicKey, session.holderKeys, session.version))}
                        </Text>
                        <RNView style={styles.waiting}>
                            <ActivityIndicator color={p.textMuted} />
                            <Text style={styles.waitingText}>{t('devices.addWaiting')}</Text>
                        </RNView>
                    </>
                )}

                {phase === 'scanFailed' && (
                    <>
                        <Text style={styles.problem} testID="device-add-scan-failed">{problem}</Text>
                        <Pressable style={styles.primary} onPress={() => void start('scan')}>
                            <Text style={styles.primaryText}>{t('devices.addScanAgain')}</Text>
                        </Pressable>
                        <Pressable style={styles.plain} onPress={() => void start('show')}>
                            <Text style={styles.plainText}>{t('devices.addShowInstead')}</Text>
                        </Pressable>
                    </>
                )}

                {phase === 'expired' && (
                    <>
                        <Text style={styles.lede}>{t('devices.addExpired')}</Text>
                        <Pressable style={styles.primary} onPress={() => void start()}>
                            <Text style={styles.primaryText}>{t('devices.addAgain')}</Text>
                        </Pressable>
                    </>
                )}

                {phase === 'enter' && received && (
                    <>
                        <Text style={styles.title}>{t('devices.enterTitle', { from: received.from })}</Text>
                        <TextInput
                            style={[styles.codeInput, wrong && styles.codeInputWrong]}
                            value={typed}
                            onChangeText={(v) => {
                                setTyped(v.replace(/[^\d ]/g, '').slice(0, 7));
                                setWrong(false);
                            }}
                            onSubmitEditing={() => void install()}
                            keyboardType="number-pad"
                            textContentType="oneTimeCode"
                            autoFocus
                            maxLength={7}
                            placeholder="000 000"
                            placeholderTextColor={p.textMuted}
                            accessibilityLabel={t('devices.enterTitle', { from: received.from })}
                            testID="device-add-code"
                        />
                        {wrong ? <Text style={styles.problem}>{t('devices.enterWrong', { from: received.from })}</Text> : null}
                        <Pressable
                            style={[styles.primary, digitsOf(typed).length !== 6 && styles.disabled]}
                            disabled={digitsOf(typed).length !== 6}
                            onPress={() => void install()}
                            testID="device-add-continue"
                        >
                            <Text style={styles.primaryText}>{t('common.continue')}</Text>
                        </Pressable>
                        <Text style={styles.why}>{t('devices.enterWhy')}</Text>
                    </>
                )}

                {phase === 'installing' && (
                    <RNView style={styles.doneWrap}>
                        <ActivityIndicator color={p.blue} />
                        <Text style={[styles.title, styles.spaced]}>
                            {progress && progress.identities > 0
                                ? t('devices.installingIdentities', {
                                      done: progress.done + progress.failed,
                                      total: progress.identities,
                                  })
                                : t('devices.installing')}
                        </Text>
                        <Text style={[styles.lede, styles.centred]}>{t('devices.installingBody')}</Text>
                    </RNView>
                )}

                {phase === 'done' && (
                    <RNView style={styles.doneWrap}>
                        <RNView style={styles.doneIcon}>
                            <Ionicons name="checkmark" size={34} color="#FFFFFF" />
                        </RNView>
                        <Text style={styles.title}>{t('devices.doneTitle')}</Text>
                        <Text style={[styles.lede, styles.centred]}>{t('devices.doneBody')}</Text>
                        {progress && progress.failed > 0 ? (
                            <Text style={styles.note}>{t('devices.doneSome', { count: progress.failed })}</Text>
                        ) : null}
                        <Pressable style={[styles.primary, styles.stretch]} onPress={() => router.replace('/(tabs)')}>
                            <Text style={styles.primaryText}>{t('devices.doneOpen')}</Text>
                        </Pressable>
                    </RNView>
                )}

                {phase === 'failed' && (
                    <>
                        <Text style={styles.problem}>{t('devices.addFailed', { reason: problem })}</Text>
                        <Pressable style={styles.primary} onPress={() => void start()}>
                            <Text style={styles.primaryText}>{t('devices.addAgain')}</Text>
                        </Pressable>
                    </>
                )}
            </ScrollView>
            </KeyboardAvoidingView>
        </RNView>
    );
}

/** A typed code's digits, whatever spacing the holder used. */
function digitsOf(s: string): string {
    return s.replace(/\D/g, '');
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        screen: { flex: 1, backgroundColor: p.screenBg },
        fill: { flex: 1 },
        body: { padding: 24, paddingTop: 28 },
        spinner: { marginTop: 48 },
        title: { fontSize: 22, fontWeight: '700', color: p.textPrimary, marginBottom: 8, textAlign: 'center' },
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
        codeInput: {
            marginTop: 20,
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
        checkLabel: { marginTop: 20, textAlign: 'center' },
        checkCode: {
            marginTop: 8,
            fontSize: 34,
            fontWeight: '700',
            letterSpacing: 6,
            textAlign: 'center',
            color: p.textPrimary,
            fontVariant: ['tabular-nums'],
        },
        why: {
            marginTop: 20,
            padding: 14,
            borderRadius: 12,
            backgroundColor: p.card,
            fontSize: 14,
            lineHeight: 20,
            color: p.textSecondary,
        },
        disabled: { opacity: 0.5 },
        spaced: { marginTop: 16 },
        centred: { textAlign: 'center' },
        primary: {
            marginTop: 24,
            backgroundColor: p.action,
            borderRadius: 14,
            paddingVertical: 16,
            paddingHorizontal: 20,
            alignItems: 'center',
        },
        primaryText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
        secondary: { marginTop: 14, paddingVertical: 10, alignItems: 'center' },
        secondaryText: { color: p.danger, fontSize: 15, fontWeight: '600' },
        problem: { marginTop: 12, fontSize: 15, lineHeight: 22, color: p.danger, textAlign: 'center' },
        note: { marginTop: 12, fontSize: 13, lineHeight: 19, color: p.textMuted, textAlign: 'center' },
        doneWrap: { alignItems: 'center', paddingTop: 24 },
        doneIcon: {
            width: 64,
            height: 64,
            borderRadius: 32,
            backgroundColor: p.green,
            alignItems: 'center',
            justifyContent: 'center',
            marginBottom: 20,
        },
        stretch: { alignSelf: 'stretch' },
        plain: { marginTop: 20, paddingVertical: 12, alignItems: 'center' },
        plainText: { color: p.action, fontSize: 15, fontWeight: '600' },
        cameraWrap: { marginTop: 24, alignSelf: 'center', width: 280, height: 280, borderRadius: 16, overflow: 'hidden' },
        camera: { flex: 1 },
    });
