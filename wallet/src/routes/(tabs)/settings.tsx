// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Settings tab — wallet configuration plus the About/version section that
 * used to live in its own tab.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import Constants from 'expo-constants';
import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useMemo, useState } from 'react';
import { ActivityIndicator, Linking, Pressable, ScrollView, StyleSheet, Switch, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { unlockWallet } from '@/components/AppLock';
import { ExternalLink } from '@/components/ExternalLink';
import { LanguagePicker } from '@/components/LanguagePicker';
import { sectionTitleStyle } from '@/components/section-title';
import { Text, View, usePalette, type Palette } from '@/components/Themed';
import { registerPushTokenAgain, replaceMainPushKey } from '@/services/push-registration';
import { getPushToken } from '@/services/push-token';
import { APP_LOCK_DEFAULT, APP_LOCK_OPTIONS, type AppLockSeconds } from '@/services/app-lock';
import { AccountDeletionBanner } from '@/components/AccountDeletionBanner';
import { useRemoveThisDevice } from '@/hooks/useRemoveThisDevice';
import { DELETE_PAGE_URL } from '@/services/account-deletion';
import { isDemo } from '@/services/demo/gate';
import { deviceIcon, listDevices } from '@/services/devices';
import { useSettingsStore, GRACE_OPTIONS } from '@/stores/settings';
import { getLogs } from '@/utils/logs';
import { TabHeader } from '@/components/TabHeader';

export default function SettingsScreen() {
    const insets = useSafeAreaInsets();
    const router = useRouter();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const { t } = useTranslation();
    const { gracePeriodSec, setGracePeriod } = useSettingsStore();
    const verificationMode = useSettingsStore((s) => s.verificationMode);
    const setVerificationMode = useSettingsStore((s) => s.setVerificationMode);
    const appLockSec = useSettingsStore((s) => s.appLockSec);
    // Any change to the lock checks Face ID first: turning it on proves it will
    // open, and nobody else holding the phone can turn it off or loosen it.
    const chooseAppLock = useCallback(
        async (choice: AppLockSeconds | null) => {
            const settings = useSettingsStore.getState();
            if (choice === settings.appLockSec) return;
            if (!(await unlockWallet(t('appLock.prompt'), t('common.cancel')))) return;
            settings.setAppLock(choice);
            settings.setAppLockAsked();
        },
        [t],
    );
    const iconBadge = useSettingsStore((s) => s.iconBadge);
    // The icon follows at once; privasys.id is told so that it stops, or
    // starts, sending this device its number.
    const chooseIconBadge = useCallback((on: boolean) => {
        useSettingsStore.getState().setIconBadge(on);
        void registerPushTokenAgain();
    }, []);
    // This phone's push key: the holder can replace it at any time. The new
    // key is registered with privasys.id before the old one is retired, so
    // no notification falls between them (services/push-key).
    const [pushKeyState, setPushKeyState] = useState<'idle' | 'busy' | 'done' | 'failed'>('idle');
    const replacePushKey = useCallback(async () => {
        setPushKeyState('busy');
        try {
            await replaceMainPushKey();
            setPushKeyState('done');
        } catch (e) {
            console.warn('[settings] could not replace the push key', e);
            setPushKeyState('failed');
        }
    }, []);
    const pushToken = getPushToken();
    // Devices shows from the first phone: it is where the phone is named.
    const [phones, setPhones] = useState(0);
    const removeThis = useRemoveThisDevice();
    useFocusEffect(
        useCallback(() => {
            void listDevices()
                .then((rows) => setPhones(rows.length))
                .catch(() => setPhones(0));
        }, []),
    );

    return (
        <RNView style={styles.screen} testID="settings-screen">
            <TabHeader title={t('settings.title')} />

            <ScrollView style={styles.scroll} contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}>
                <AccountDeletionBanner />
                <LanguagePicker />

                {/* App lock (services/app-lock). Not in the demo build. */}
                {isDemo() ? null : (
                    <>
                        <Text style={styles.sectionTitle}>{t('appLock.title')}</Text>
                        <RNView style={styles.toggleRow}>
                            <RNView style={styles.toggleText}>
                                <Text style={styles.toggleLabel}>{t('appLock.offerHeading')}</Text>
                                <Text style={styles.toggleHint}>{t('appLock.settingsDescription')}</Text>
                            </RNView>
                            <Switch
                                value={appLockSec != null}
                                onValueChange={(on) => void chooseAppLock(on ? APP_LOCK_DEFAULT : null)}
                                trackColor={{ false: p.border, true: p.green }}
                                thumbColor="#FFFFFF"
                                accessibilityLabel={t('appLock.offerHeading')}
                                testID="settings-app-lock"
                            />
                        </RNView>
                        {/* When it locks again, once it is on. */}
                        {appLockSec == null ? null : (
                            <View style={styles.optionsRow}>
                                {APP_LOCK_OPTIONS.map((sec) => (
                                    <Pressable
                                        key={String(sec)}
                                        style={[styles.optionButton, appLockSec === sec && styles.optionButtonActive]}
                                        onPress={() => void chooseAppLock(sec)}
                                        accessibilityRole="button"
                                        accessibilityState={{ selected: appLockSec === sec }}
                                        testID={`settings-app-lock-${sec}`}
                                    >
                                        <Text style={[styles.optionText, appLockSec === sec && styles.optionTextActive]}>
                                            {sec === 0 ? t('settings.gracePeriodAlways') : t('appLock.minutes', { count: sec / 60 })}
                                        </Text>
                                    </Pressable>
                                ))}
                            </View>
                        )}
                    </>
                )}

                {/* The number on the app's icon. */}
                {isDemo() ? null : (
                    <>
                        <Text style={styles.sectionTitle}>{t('settings.iconBadgeTitle')}</Text>
                        <RNView style={styles.toggleRow}>
                            <RNView style={styles.toggleText}>
                                <Text style={styles.toggleLabel}>{t('settings.iconBadgeLabel')}</Text>
                                <Text style={styles.toggleHint}>{t('settings.iconBadgeHint')}</Text>
                            </RNView>
                            <Switch
                                value={iconBadge}
                                onValueChange={chooseIconBadge}
                                trackColor={{ false: p.border, true: p.green }}
                                thumbColor="#FFFFFF"
                                accessibilityLabel={t('settings.iconBadgeLabel')}
                                testID="settings-icon-badge"
                            />
                        </RNView>
                        {pushToken ? (
                            <>
                                <RNView style={styles.toggleRow}>
                                    <RNView style={styles.toggleText}>
                                        <Text style={styles.toggleLabel}>{t('settings.pushTokenLabel')}</Text>
                                        {/* Whole and selectable: Expo requires the wallet's
                                            access token to send, so a copied token sends nothing. */}
                                        <Text style={styles.toggleHint} selectable>
                                            {pushToken}
                                        </Text>
                                    </RNView>
                                </RNView>
                                <Text style={[styles.sectionDescription, styles.pushKeyHint]}>{t('settings.pushKeyHint')}</Text>
                                <Pressable
                                    style={[styles.actionButton, pushKeyState === 'busy' && styles.actionButtonIdle]}
                                    onPress={replacePushKey}
                                    disabled={pushKeyState === 'busy'}
                                    accessibilityRole="button"
                                    testID="settings-replace-push-key"
                                >
                                    {pushKeyState === 'busy' ? (
                                        <ActivityIndicator size="small" color="#FFFFFF" />
                                    ) : (
                                        <Text style={styles.actionButtonText}>{t('settings.pushKeyReplace')}</Text>
                                    )}
                                </Pressable>
                                {pushKeyState === 'done' ? (
                                    <Text style={styles.pushKeyStatus}>{t('settings.pushKeyReplaced')}</Text>
                                ) : null}
                                {pushKeyState === 'failed' ? (
                                    <Text style={styles.pushKeyStatus}>{t('settings.pushKeyFailed')}</Text>
                                ) : null}
                            </>
                        ) : null}
                    </>
                )}

                {/* Grace Period */}
                <Text style={styles.sectionTitle}>{t('settings.gracePeriodTitle')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.gracePeriodDescription')}</Text>
                <View style={styles.optionsRow}>
                    {GRACE_OPTIONS.map((sec) => (
                        <Pressable
                            key={sec}
                            style={[
                                styles.optionButton,
                                gracePeriodSec === sec && styles.optionButtonActive
                            ]}
                            onPress={() => setGracePeriod(sec)}
                        >
                            <Text
                                style={[
                                    styles.optionText,
                                    gracePeriodSec === sec && styles.optionTextActive
                                ]}
                            >
                                {sec === 0
                                    ? t('settings.gracePeriodAlways')
                                    : t('settings.gracePeriodSeconds', { count: sec })}
                            </Text>
                        </Pressable>
                    ))}
                </View>

                {/* Enclave verification mode */}
                <Text style={styles.sectionTitle}>{t('settings.verificationTitle')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.verificationDescription')}</Text>
                <View style={styles.optionsRow}>
                    {([
                        { key: 'deterministic', label: t('settings.verificationDeterministic') },
                        { key: 'challenge', label: t('settings.verificationChallenge') },
                    ] as const).map((opt) => (
                        <Pressable
                            key={opt.key}
                            style={[
                                styles.optionButton,
                                verificationMode === opt.key && styles.optionButtonActive
                            ]}
                            onPress={() => setVerificationMode(opt.key)}
                        >
                            <Text
                                style={[
                                    styles.optionText,
                                    verificationMode === opt.key && styles.optionTextActive
                                ]}
                            >
                                {opt.label}
                            </Text>
                        </Pressable>
                    ))}
                </View>

                {/* Registered credentials moved to Profile → Danger Zone:
                    removing one can permanently lock an account (re-registering
                    mints a NEW identity; the old one needs recovery), which is
                    account surgery, not a setting. */}

                {phones > 0 ? (
                    <>
                        <Text style={styles.sectionTitle}>{t('devices.settingsTitle')}</Text>
                        <Text style={styles.sectionDescription}>{t('devices.settingsDescription')}</Text>
                        <Pressable style={styles.logsButton} testID="settings-devices" onPress={() => router.push('/devices' as never)}>
                            <Ionicons name={deviceIcon('', true)} size={18} color={p.textPrimary} />
                            <Text style={styles.logsButtonText}>{t('devices.settingsRow', { count: phones })}</Text>
                            <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                        </Pressable>
                    </>
                ) : null}

                {/* How connecting works — the only way back into the
                    first-connection explainer once it has been seen or
                    skipped, so it is not optional. */}
                <Text style={styles.sectionTitle}>{t('firstConnect.settingsTitle')}</Text>
                <Text style={styles.sectionDescription}>{t('firstConnect.settingsDescription')}</Text>
                <Pressable style={styles.logsButton} onPress={() => router.push('/how-it-works')}>
                    <Ionicons name="shield-checkmark-outline" size={18} color={p.textPrimary} />
                    <Text style={styles.logsButtonText}>{t('firstConnect.settingsRow')}</Text>
                    <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                </Pressable>

                {/* Logs */}
                <Text style={styles.sectionTitle}>{t('settings.logsTitle')}</Text>
                <Text style={styles.sectionDescription}>
                    {t('settings.logsDescription', { count: getLogs().length })}
                </Text>
                <Pressable style={styles.logsButton} onPress={() => router.push('/logs')}>
                    <Ionicons name="document-text-outline" size={18} color={p.textPrimary} />
                    <Text style={styles.logsButtonText}>{t('settings.logsView')}</Text>
                    <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
                </Pressable>

                {/* About — one tile: everything as key/value rows. */}
                <Text style={styles.sectionTitle}>{t('settings.aboutTitle')}</Text>
                <View style={styles.buildInfoCard}>
                    <BuildInfoRow label={t('settings.aboutVersion')} value={Constants.expoConfig?.extra?.CODE_VERSION} />
                    <BuildInfoRow label={t('settings.aboutBuildNumber')} value={Constants.expoConfig?.extra?.BUILD_NUMBER} />
                    <BuildInfoRow label={t('settings.aboutBuildId')} value={Constants.expoConfig?.extra?.BUILD_ID?.slice(0, 7)} />
                    <BuildInfoRow label={t('settings.aboutBuildType')} value={Constants.expoConfig?.extra?.STAGE} />
                    <BuildInfoRow label={t('settings.aboutCommitId')} value={Constants.expoConfig?.extra?.COMMIT_HASH?.slice(0, 7)} />
                    {/* Legal identity. A company name and its registration read
                        the same in every language and are never translated. */}
                    <BuildInfoRow label={t('settings.aboutDeveloper')} value="Privasys Ltd" />
                    <BuildInfoRow label={t('settings.aboutRegistered')} value="England & Wales" />
                    <BuildInfoRow label={t('settings.aboutCompanyNo')} value="16866500" />
                    <View style={styles.buildInfoRow}>
                        <Text style={styles.buildInfoLabel}>{t('settings.aboutWebsite')}</Text>
                        <ExternalLink href="https://privasys.org">
                            <Text style={styles.buildInfoLink}>privasys.org</Text>
                        </ExternalLink>
                    </View>
                </View>

                {/* This device and your account, last, after a divider: the actions that
                    remove things sit apart from the settings above.  Remove this device only when the
                    holder has another: on the only one there is nothing to
                    move to, and a phone is moved by adding the new one first.
                    Deleting the account is a page at privasys.id. */}
                {isDemo() ? null : (
                    <>
                        <View style={styles.dangerRule} accessibilityRole="header">
                            <View style={styles.dangerLine} />
                            <Text style={styles.dangerTitle}>{t('profile.dangerZone')}</Text>
                            <View style={styles.dangerLine} />
                        </View>
                        <Text style={styles.sectionTitle}>{t('accountDeletion.sectionTitle')}</Text>
                        {phones > 1 ? (
                            <>
                                <Text style={styles.sectionDescription}>{t('accountDeletion.removeDeviceHint')}</Text>
                                <Pressable
                                    style={styles.logsButton}
                                    onPress={removeThis.confirm}
                                    disabled={removeThis.busy}
                                    testID="settings-remove-device"
                                >
                                    <Ionicons name="exit-outline" size={18} color={p.danger} />
                                    <Text style={[styles.logsButtonText, { color: p.danger }]}>{t('devices.removeThis')}</Text>
                                    {removeThis.busy ? <ActivityIndicator color={p.textMuted} /> : null}
                                </Pressable>
                            </>
                        ) : (
                            <Text style={styles.sectionDescription}>{t('accountDeletion.onlyDeviceHint')}</Text>
                        )}
                        <Text style={styles.sectionDescription}>{t('accountDeletion.deleteAccountHint')}</Text>
                        <Pressable
                            style={styles.logsButton}
                            onPress={() => void Linking.openURL(DELETE_PAGE_URL)}
                            testID="settings-delete-account"
                        >
                            <Ionicons name="trash-outline" size={18} color={p.danger} />
                            <Text style={[styles.logsButtonText, { color: p.danger }]}>{t('accountDeletion.deleteAccount')}</Text>
                            <Ionicons name="open-outline" size={18} color={p.textMuted} />
                        </Pressable>
                    </>
                )}
            </ScrollView>
        </RNView>
    );
}

function BuildInfoRow({ label, value }: { label: string; value?: string }) {
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    return (
        <View style={styles.buildInfoRow}>
            <Text style={styles.buildInfoLabel}>{label}</Text>
            <Text style={styles.buildInfoValue}>{value ?? '-'}</Text>
        </View>
    );
}

const makeStyles = (p: Palette) => StyleSheet.create({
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
