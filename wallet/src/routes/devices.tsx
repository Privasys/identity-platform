// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The holder's phones. Reached from Settings. This phone can be renamed; the
 * name shows on the holder's other phones and on the sign-in gate of browsers
 * it signs in to. Any phone can remove another at any time (a lost phone
 * included), and a phone can remove itself (services/device-flows), but not
 * when it is the only one: that would clear the only copy of the wallet.
 *
 * It is also where the holder turns on pinned wallet keys (services/holder):
 * their devices then approve their vault keys themselves. Turning it on makes
 * a new recovery phrase, shown here as every phrase is shown. It turns on only
 * once every phone of the holder has published its keys; until then the card
 * names the phones that must first open the updated wallet. A removal this
 * phone cannot sign into the holder record asks for the recovery phrase.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import * as Clipboard from 'expo-clipboard';
import * as Device from 'expo-device';
import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useMemo, useState } from 'react';
import { ActivityIndicator, Alert, KeyboardAvoidingView, Modal, Platform, Pressable, RefreshControl, ScrollView, StyleSheet, TextInput, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { useRemoveThisDevice } from '@/hooks/useRemoveThisDevice';
import { startAddDevice } from '@/services/add-device-intent';
import { revokeDevice, type InstallProgress } from '@/services/device-flows';
import { MAX_DEVICES, deviceIcon, listDevices, renameDevice, syncRegistry, type RegistryDevice } from '@/services/devices';
import { enrolThisPhone, HolderError, isApprovalCancelled, pinnedHolder, turnOnPinning } from '@/services/holder';
import { ensurePrivasysSession } from '@/services/privasys-id';
import { getPushToken } from '@/services/push-token';

type Row = { device: RegistryDevice; isThis: boolean };

/** What the pinning box shows, from what this phone knows of its holder. */
function pinState(h: { enrolled: boolean } | null): 'here' | 'elsewhere' | 'off' {
    return !h ? 'off' : h.enrolled ? 'here' : 'elsewhere';
}

export default function DevicesScreen() {
    const { t, i18n } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const insets = useSafeAreaInsets();
    const router = useRouter();

    const [rows, setRows] = useState<Row[]>([]);
    const [busy, setBusy] = useState<string | null>(null);
    const [progress, setProgress] = useState<InstallProgress | null>(null);
    const [renaming, setRenaming] = useState<string | null>(null);
    // 'here': this phone approves; 'elsewhere': the record is on, but this
    // phone is not in it yet; 'off': no record.
    const [pinned, setPinned] = useState<'here' | 'elsewhere' | 'off' | null>(null);
    const [pinning, setPinning] = useState(false);
    // The phones that must open the updated wallet before pinning can turn on.
    const [notReady, setNotReady] = useState<string[]>([]);
    // The phone whose removal waits for the recovery phrase.

    const load = useCallback(async () => {
        setPinned(pinState(await pinnedHolder().catch(() => null)));
        setRows(await listDevices());
        try {
            // A sync may bring the holder record another phone signed.
            await syncRegistry();
            setRows(await listDevices());
            setPinned(pinState(await pinnedHolder().catch(() => null)));
        } catch {
            /* the list on this phone is shown */
        }
    }, []);

    useFocusEffect(
        useCallback(() => {
            void load();
        }, [load]),
    );

    // Opening the screen syncs only while a session is open (25 minutes), so
    // a phone added from elsewhere can be missing here. Pulling down opens one
    // (Face ID) and syncs.
    const [refreshing, setRefreshing] = useState(false);
    const refresh = useCallback(async () => {
        setRefreshing(true);
        try {
            const { sessionToken } = await ensurePrivasysSession();
            await syncRegistry(sessionToken);
            setRows(await listDevices());
            setPinned(pinState(await pinnedHolder().catch(() => null)));
        } catch (e: any) {
            if (!isApprovalCancelled(e)) console.warn('[devices] refresh failed:', e?.message ?? e);
        } finally {
            setRefreshing(false);
        }
    }, []);

    const added = (d: RegistryDevice) =>
        t('devices.added', {
            date: new Date(d.createdAt * 1000).toLocaleDateString(i18n.language, { day: 'numeric', month: 'long', year: 'numeric' }),
        });

    // Revoke a phone; with pinned wallet keys, its removal from the holder
    // record first.
    const revoke = async (d: RegistryDevice) => {
        setBusy(d.id);
        setProgress(null);
        try {
            const r = await revokeDevice(d, setProgress, t('devices.revokeConfirm'));
            Alert.alert(
                r.failed > 0 ? t('devices.revokePartial', { name: d.name, count: r.failed }) : t('devices.revoked', { name: d.name }),
            );
        } catch (e: any) {
            if (!isApprovalCancelled(e)) Alert.alert(t('devices.revokeFailed', { reason: e?.message ?? String(e) }));
        } finally {
            setBusy(null);
            void load();
        }
    };

    const confirmRevoke = (d: RegistryDevice) =>
        Alert.alert(t('devices.revokeTitle', { name: d.name }), `${t('devices.revokeBody')}\n\n${t('devices.revokeOtherPasskeys')}`, [
            { text: t('common.cancel'), style: 'cancel' },
            { text: t('devices.revokeConfirm'), style: 'destructive', onPress: () => void revoke(d) },
        ]);

    const saveName = async () => {
        const name = renaming ?? '';
        setRenaming(null);
        await renameDevice(name);
        setRows(await listDevices());
        try {
            await syncRegistry();
        } catch {
            /* reaches the other phones at the next sync */
        }
    };

    // A phone that holds the record but is not in it: the root enrols it.
    const enrolHere = async () => {
        setPinning(true);
        try {
            const sess = await ensurePrivasysSession();
            await enrolThisPhone(t('devices.pinEnrolHere'), sess.sessionToken);
        } catch (e: any) {
            if (!isApprovalCancelled(e)) Alert.alert(t('common.error'), e?.message ?? String(e));
        } finally {
            setPinning(false);
            setPinned(pinState(await pinnedHolder().catch(() => null)));
        }
    };

    // Pinned wallet keys, for a holder with no holder record yet. The phone's
    // unlock is the confirmation; the recovery phrase is not touched.
    const turnOn = async () => {
        setPinning(true);
        setNotReady([]);
        try {
            const sess = await ensurePrivasysSession();
            await turnOnPinning(sess.sessionToken, t('devices.pinAction'));
        } catch (e: any) {
            if (e instanceof HolderError && e.reason === 'phones-not-ready') setNotReady(e.phones);
            // Another phone turned it on first: this one now holds its record.
            else if (e instanceof HolderError && e.reason === 'has-record') return;
            else if (!isApprovalCancelled(e)) Alert.alert(t('common.error'), e?.message ?? String(e));
        } finally {
            setPinning(false);
            setPinned(pinState(await pinnedHolder().catch(() => null)));
        }
    };

    const pushToken = getPushToken();
    const [copied, setCopied] = useState(false);
    const copyToken = async (token: string) => {
        await Clipboard.setStringAsync(token);
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
    };

    // The same as Settings' Remove this device, offline fallback included.
    const removeThis = useRemoveThisDevice();

    return (
        <RNView style={styles.screen} testID="devices-screen">
            <SubPageHeader title={t('devices.title')} />
            <ScrollView
                contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 32 }]}
                refreshControl={<RefreshControl refreshing={refreshing} onRefresh={() => void refresh()} tintColor={p.blue} />}
            >
                <Text style={styles.lede}>{t('devices.lede')}</Text>
                {rows.map(({ device, isThis }) => (
                    <RNView key={device.id} style={styles.card}>
                        <Ionicons name={deviceIcon(device.name, isThis)} size={22} color={p.textSecondary} />
                        <RNView style={styles.cardText}>
                            <Text style={styles.name}>{device.name}</Text>
                            <Text style={styles.meta}>{isThis ? `${t('devices.thisPhone')} · ${added(device)}` : added(device)}</Text>
                            {/* What this phone knows of itself. The push token can be copied:
                                Expo requires the wallet's access token to send, so a copied
                                token sends nothing. */}
                            {isThis ? (
                                <RNView style={styles.attrs}>
                                    {Device.modelName ? (
                                        <RNView style={styles.attrRow}>
                                            <Text style={styles.attrLabel}>{t('devices.model')}</Text>
                                            <Text style={styles.attrValue}>{Device.modelName}</Text>
                                        </RNView>
                                    ) : null}
                                    {Device.osVersion ? (
                                        <RNView style={styles.attrRow}>
                                            <Text style={styles.attrLabel}>{t('devices.system')}</Text>
                                            <Text style={styles.attrValue}>
                                                {Platform.OS === 'ios' ? 'iOS' : Platform.OS === 'android' ? 'Android' : Platform.OS} {Device.osVersion}
                                            </Text>
                                        </RNView>
                                    ) : null}
                                    {pushToken ? (
                                        <RNView style={styles.attrRow}>
                                            <Text style={styles.attrLabel}>{t('devices.pushToken')}</Text>
                                            <Text style={styles.attrValue} numberOfLines={1} ellipsizeMode="middle" selectable>
                                                {pushToken}
                                            </Text>
                                            <Pressable
                                                onPress={() => void copyToken(pushToken)}
                                                hitSlop={10}
                                                accessibilityRole="button"
                                                accessibilityLabel={t('common.copy')}
                                                testID="devices-copy-push-token"
                                            >
                                                <Ionicons name={copied ? 'checkmark' : 'copy-outline'} size={16} color={p.action} />
                                            </Pressable>
                                        </RNView>
                                    ) : null}
                                </RNView>
                            ) : null}
                        </RNView>
                        {isThis ? (
                            <Pressable disabled={!!busy} onPress={() => setRenaming(device.name)} hitSlop={8}>
                                <Text style={styles.rename}>{t('devices.rename')}</Text>
                            </Pressable>
                        ) : (busy === device.id ? (
                                <RNView style={styles.busy}>
                                    <ActivityIndicator color={p.danger} />
                                    {progress && progress.identities > 0 ? (
                                        <Text style={styles.meta}>
                                            {t('devices.revoking', {
                                                done: progress.done + progress.failed,
                                                total: progress.identities,
                                            })}
                                        </Text>
                                    ) : null}
                                </RNView>
                            ) : (
                                <Pressable disabled={!!busy} onPress={() => confirmRevoke(device)} hitSlop={8}>
                                    <Text style={styles.remove}>{t('devices.revoke')}</Text>
                                </Pressable>
                            ))}
                    </RNView>
                ))}

                {pinned !== null ? (
                    <RNView style={styles.pinCard} testID="devices-pin">
                        <Text style={styles.name}>{t('devices.pinTitle')}</Text>
                        <Text style={styles.meta}>
                            {t(pinned === 'here' ? 'devices.pinOn' : pinned === 'elsewhere' ? 'devices.pinNotHere' : 'devices.pinBody')}
                        </Text>
                        {pinned === 'off' && notReady.length > 0 ? (
                            <Text style={styles.notReady} testID="devices-pin-not-ready">
                                {t('devices.pinPhonesNotReady', { names: notReady.join(', ') })}
                            </Text>
                        ) : null}
                        {pinned === 'here' ? null : (
                            <Pressable
                                style={styles.pinButton}
                                disabled={!!busy || pinning}
                                onPress={pinned === 'elsewhere' ? enrolHere : turnOn}
                                testID={pinned === 'elsewhere' ? 'devices-pin-enrol-here' : undefined}
                            >
                                {pinning ? (
                                    <ActivityIndicator color={p.action} />
                                ) : (
                                    <Text style={styles.pinButtonText}>
                                        {t(pinned === 'elsewhere' ? 'devices.pinEnrolHere' : 'devices.pinAction')}
                                    </Text>
                                )}
                            </Pressable>
                        )}
                    </RNView>
                ) : null}

                {/* Where adding a device starts: a new device's code reaching
                    the wallet any other way sends nothing (device-send). */}
                <Pressable
                    style={[styles.pinButton, styles.addDevice]}
                    disabled={!!busy}
                    onPress={() => {
                        startAddDevice();
                        router.push('/scan');
                    }}
                    testID="devices-add"
                >
                    <Text style={styles.pinButtonText}>{t('devices.addStart')}</Text>
                </Pressable>
                {/* Or the other way round: this device shows a code, and the new
                    one scans it (device-invite). */}
                <Pressable
                    style={styles.addShow}
                    disabled={!!busy}
                    onPress={() => {
                        startAddDevice();
                        router.push('/device-invite' as never);
                    }}
                    testID="devices-add-show"
                >
                    <Text style={styles.addShowText}>{t('devices.inviteShow')}</Text>
                </Pressable>
                <Text style={styles.note}>{t('devices.addHint')}</Text>
                <Text style={styles.note}>{t('devices.limitNote', { max: MAX_DEVICES })}</Text>

                {rows.length > 1 ? (
                    <Pressable style={styles.removeThis} disabled={!!busy || removeThis.busy} onPress={removeThis.confirm}>
                        {removeThis.busy ? (
                            <ActivityIndicator color={p.danger} />
                        ) : (
                            <Text style={styles.removeThisText}>{t('devices.removeThis')}</Text>
                        )}
                    </Pressable>
                ) : null}
            </ScrollView>

            <Modal visible={renaming !== null} transparent animationType="fade" onRequestClose={() => setRenaming(null)}>
                <KeyboardAvoidingView style={styles.backdrop} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
                    <RNView style={styles.sheet}>
                        <Text style={styles.sheetTitle}>{t('devices.renameTitle')}</Text>
                        <Text style={styles.sheetBody}>{t('devices.renameBody')}</Text>
                        <TextInput
                            style={styles.input}
                            value={renaming ?? ''}
                            onChangeText={setRenaming}
                            maxLength={40}
                            autoFocus
                            selectTextOnFocus
                            returnKeyType="done"
                            onSubmitEditing={saveName}
                            placeholderTextColor={p.textMuted}
                        />
                        <RNView style={styles.sheetButtons}>
                            <Pressable onPress={() => setRenaming(null)} hitSlop={8}>
                                <Text style={styles.sheetCancel}>{t('common.cancel')}</Text>
                            </Pressable>
                            <Pressable onPress={saveName} hitSlop={8}>
                                <Text style={styles.sheetSave}>{t('common.save')}</Text>
                            </Pressable>
                        </RNView>
                    </RNView>
                </KeyboardAvoidingView>
            </Modal>

        </RNView>
    );
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        screen: { flex: 1, backgroundColor: p.screenBg },
        body: { padding: 20, paddingTop: 20 },
        lede: { fontSize: 14, lineHeight: 20, color: p.textSecondary, marginBottom: 16 },
        card: {
            flexDirection: 'row',
            alignItems: 'center',
            gap: 14,
            backgroundColor: p.card,
            borderRadius: 12,
            padding: 16,
            marginBottom: 8,
        },
        cardText: { flex: 1 },
        name: { fontSize: 15, fontWeight: '600', color: p.textPrimary, marginBottom: 2 },
        meta: { fontSize: 12.5, color: p.textSecondary },
        attrs: { marginTop: 8, gap: 4 },
        attrRow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
        attrLabel: { fontSize: 12.5, color: p.textMuted, width: 84 },
        attrValue: { flex: 1, fontSize: 12.5, color: p.textPrimary },
        busy: { alignItems: 'flex-end', gap: 4 },
        remove: { color: p.danger, fontSize: 14, fontWeight: '600' },
        rename: { color: p.action, fontSize: 14, fontWeight: '600' },
        backdrop: { flex: 1, justifyContent: 'center', padding: 24, backgroundColor: 'rgba(0,0,0,0.45)' },
        sheet: { backgroundColor: p.card, borderRadius: 16, padding: 20 },
        sheetTitle: { fontSize: 17, fontWeight: '700', color: p.textPrimary, marginBottom: 6 },
        sheetBody: { fontSize: 13.5, lineHeight: 19, color: p.textSecondary, marginBottom: 14 },
        input: {
            borderWidth: 1,
            borderColor: p.border,
            borderRadius: 10,
            paddingHorizontal: 12,
            paddingVertical: 10,
            fontSize: 16,
            color: p.textPrimary,
        },
        sheetButtons: { flexDirection: 'row', justifyContent: 'flex-end', gap: 24, marginTop: 18 },
        sheetCancel: { fontSize: 15, color: p.textSecondary },
        sheetSave: { fontSize: 15, fontWeight: '700', color: p.action },
        note: { marginTop: 14, fontSize: 13, lineHeight: 19, color: p.textMuted },
        removeThis: {
            marginTop: 28,
            borderRadius: 14,
            borderWidth: 1,
            borderColor: p.danger,
            paddingVertical: 14,
            alignItems: 'center',
        },
        removeThisText: { color: p.danger, fontSize: 15, fontWeight: '600' },
        pinCard: { backgroundColor: p.card, borderRadius: 12, padding: 16, marginTop: 16, gap: 6 },
        pinButton: {
            marginTop: 8,
            borderRadius: 10,
            borderWidth: 1,
            borderColor: p.action,
            paddingVertical: 10,
            alignItems: 'center',
        },
        pinButtonText: { color: p.action, fontSize: 15, fontWeight: '600' },
        addDevice: { marginTop: 20 },
        addShow: { marginTop: 4, paddingVertical: 12, alignItems: 'center' },
        addShowText: { color: p.action, fontSize: 15, fontWeight: '600' },
        notReady: { fontSize: 12.5, lineHeight: 18, color: p.danger },
    });
