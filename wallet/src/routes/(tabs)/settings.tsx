// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Settings tab: a short list of rows, each opening its page (Language,
 * Security, Devices, How connecting works, Logs, About), and apart at the end
 * the actions that remove things.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import Constants from 'expo-constants';
import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useMemo, useState, type ComponentProps } from 'react';
import { ActivityIndicator, Linking, Pressable, ScrollView, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { AccountDeletionBanner } from '@/components/AccountDeletionBanner';
import { LanguagePicker } from '@/components/LanguagePicker';
import { makeSettingsStyles } from '@/components/settings-styles';
import { TabHeader } from '@/components/TabHeader';
import { Text, View, usePalette } from '@/components/Themed';
import { useRemoveThisDevice } from '@/hooks/useRemoveThisDevice';
import { DELETE_PAGE_URL } from '@/services/account-deletion';
import { isDemo } from '@/services/demo/gate';
import { deviceIcon, listDevices } from '@/services/devices';

export default function SettingsScreen() {
    const insets = useSafeAreaInsets();
    const router = useRouter();
    const p = usePalette();
    const styles = useMemo(() => makeSettingsStyles(p), [p]);
    const { t } = useTranslation();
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

    /** One row: an icon, its label, what it is set to, and the page it opens. */
    const row = (icon: ComponentProps<typeof Ionicons>['name'], label: string, path: string, value?: string, testID?: string) => (
        <Pressable style={styles.logsButton} onPress={() => router.push(path as never)} accessibilityRole="button" testID={testID}>
            <Ionicons name={icon} size={18} color={p.textPrimary} />
            <Text style={styles.logsButtonText} numberOfLines={1}>
                {label}
            </Text>
            {value ? <Text style={styles.rowValue}>{value}</Text> : null}
            <Ionicons name="chevron-forward" size={18} color={p.textMuted} />
        </Pressable>
    );

    return (
        <RNView style={styles.screen} testID="settings-screen">
            <TabHeader title={t('settings.title')} />

            <ScrollView style={styles.scroll} contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}>
                <AccountDeletionBanner />
                <LanguagePicker />

                <Text style={styles.sectionTitle}>{t('settings.security')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.securityDescription')}</Text>
                {row('lock-closed-outline', t('settings.securityRow'), '/security-settings', undefined, 'settings-security')}

                {phones > 0 ? (
                    <>
                        <Text style={styles.sectionTitle}>{t('devices.settingsTitle')}</Text>
                        <Text style={styles.sectionDescription}>{t('devices.settingsDescription')}</Text>
                        {row(deviceIcon('', true), t('devices.settingsRow', { count: phones }), '/devices', undefined, 'settings-devices')}
                    </>
                ) : null}

                {/* How connecting works is the only way back into the
                    first-connection explainer once it has been seen or skipped. */}
                <Text style={styles.sectionTitle}>{t('settings.help')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.helpDescription')}</Text>
                {row('shield-checkmark-outline', t('firstConnect.settingsRow'), '/how-it-works')}
                {row('document-text-outline', t('settings.logsView'), '/logs')}

                <Text style={styles.sectionTitle}>{t('settings.aboutTitle')}</Text>
                <Text style={styles.sectionDescription}>{t('settings.aboutDescription')}</Text>
                {row('information-circle-outline', t('settings.aboutVersion'), '/about', Constants.expoConfig?.extra?.CODE_VERSION, 'settings-about')}

                {/* This device and your account, last, after a divider: the actions that
                    remove things sit apart from the settings above. Remove this device only when the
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
