// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Settings → Security: the app lock, the Face ID grace period, how enclaves
 * are verified, and this phone's notification key.
 */

import * as Clipboard from 'expo-clipboard';
import Constants from 'expo-constants';
import { useCallback, useMemo, useState } from 'react';
import { ActivityIndicator, Alert, Pressable, ScrollView, Switch, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { unlockWallet } from '@/components/AppLock';
import { makeSettingsStyles } from '@/components/settings-styles';
import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, View, usePalette } from '@/components/Themed';
import { APP_LOCK_DEFAULT, APP_LOCK_OPTIONS, type AppLockSeconds } from '@/services/app-lock';
import { isDemo } from '@/services/demo/gate';
import { makeInteropVector, showsInteropVector } from '@/services/interop-vector';
import { replaceMainPushKey } from '@/services/push-registration';
import { getPushToken } from '@/services/push-token';
import { GRACE_OPTIONS, useSettingsStore } from '@/stores/settings';

/** Preview and development builds only: never in a store build. */
const TEST_BUILD = showsInteropVector(((Constants.expoConfig?.extra ?? {}) as Record<string, string | undefined>).STAGE);

export default function SecuritySettingsScreen() {
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const styles = useMemo(() => makeSettingsStyles(p), [p]);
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
    // This phone's notification key: the holder can replace it at any time.
    // The new key is registered with privasys.id before the old one is
    // retired, so no notification falls between them (services/push-key).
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
    // A test fixture for privasys.id's ML-DSA checks, copied to the clipboard.
    // Test builds only, until Android's ML-DSA keys are confirmed; English,
    // as nothing here reaches a store build.
    const copyInteropVector = useCallback(async () => {
        try {
            const v = await makeInteropVector();
            await Clipboard.setStringAsync(JSON.stringify(v));
            Alert.alert('Copied', 'The ML-DSA test vector is on the clipboard.');
        } catch (e) {
            Alert.alert('No test vector', e instanceof Error ? e.message : String(e));
        }
    }, []);

    return (
        <RNView style={styles.screen} testID="security-settings-screen">
            <SubPageHeader title={t('settings.security')} />
            <ScrollView style={styles.scroll} contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}>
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

                {/* Grace period */}
                <Text style={styles.sectionTitle}>{t('settings.gracePeriodTitle')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.gracePeriodDescription')}</Text>
                <View style={styles.optionsRow}>
                    {GRACE_OPTIONS.map((sec) => (
                        <Pressable
                            key={sec}
                            style={[styles.optionButton, gracePeriodSec === sec && styles.optionButtonActive]}
                            onPress={() => setGracePeriod(sec)}
                        >
                            <Text style={[styles.optionText, gracePeriodSec === sec && styles.optionTextActive]}>
                                {sec === 0 ? t('settings.gracePeriodAlways') : t('settings.gracePeriodSeconds', { count: sec })}
                            </Text>
                        </Pressable>
                    ))}
                </View>

                {/* Enclave verification mode */}
                <Text style={styles.sectionTitle}>{t('settings.verificationTitle')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.verificationDescription')}</Text>
                <View style={styles.optionsRow}>
                    {(
                        [
                            { key: 'deterministic', label: t('settings.verificationDeterministic') },
                            { key: 'challenge', label: t('settings.verificationChallenge') },
                        ] as const
                    ).map((opt) => (
                        <Pressable
                            key={opt.key}
                            style={[styles.optionButton, verificationMode === opt.key && styles.optionButtonActive]}
                            onPress={() => setVerificationMode(opt.key)}
                        >
                            <Text style={[styles.optionText, verificationMode === opt.key && styles.optionTextActive]}>{opt.label}</Text>
                        </Pressable>
                    ))}
                </View>

                {/* This phone's notification key. Its push token is on Devices. */}
                {isDemo() || !pushToken ? null : (
                    <>
                        <Text style={styles.sectionTitle}>{t('settings.iconBadgeTitle')}</Text>
                        <Text style={styles.sectionDescription}>{t('settings.pushKeyHint')}</Text>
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
                        {pushKeyState === 'done' ? <Text style={styles.pushKeyStatus}>{t('settings.pushKeyReplaced')}</Text> : null}
                        {pushKeyState === 'failed' ? <Text style={styles.pushKeyStatus}>{t('settings.pushKeyFailed')}</Text> : null}
                    </>
                )}

                {TEST_BUILD ? (
                    <>
                        <Text style={styles.sectionTitle}>ML-DSA test vector</Text>
                        <Text style={styles.sectionDescription}>
                            Test builds only. Signs fixed test values with a throwaway ML-DSA key, deletes the key, and copies the result.
                        </Text>
                        <Pressable style={styles.actionButton} onPress={copyInteropVector} accessibilityRole="button" testID="settings-mldsa-vector">
                            <Text style={styles.actionButtonText}>Copy ML-DSA test vector</Text>
                        </Pressable>
                    </>
                ) : null}
            </ScrollView>
        </RNView>
    );
}
