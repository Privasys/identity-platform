// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Settings → About: this build and who makes the wallet.
 */

import Constants from 'expo-constants';
import { useMemo } from 'react';
import { ScrollView, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { ExternalLink } from '@/components/ExternalLink';
import { makeSettingsStyles } from '@/components/settings-styles';
import { SubPageHeader } from '@/components/SubPageHeader';
import { Text, View, usePalette } from '@/components/Themed';

export default function AboutScreen() {
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const styles = useMemo(() => makeSettingsStyles(p), [p]);
    const { t } = useTranslation();
    const extra = Constants.expoConfig?.extra;

    const row = (label: string, value?: string) => (
        <View style={styles.buildInfoRow}>
            <Text style={styles.buildInfoLabel}>{label}</Text>
            <Text style={styles.buildInfoValue}>{value ?? '-'}</Text>
        </View>
    );

    return (
        <RNView style={styles.screen} testID="about-screen">
            <SubPageHeader title={t('settings.aboutTitle')} />
            <ScrollView style={styles.scroll} contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 32 }]}>
                <View style={styles.buildInfoCard}>
                    {row(t('settings.aboutVersion'), extra?.CODE_VERSION)}
                    {row(t('settings.aboutBuildNumber'), extra?.BUILD_NUMBER)}
                    {row(t('settings.aboutBuildType'), extra?.STAGE)}
                    {/* The commit this build was made from, on GitHub: the wallet's source is public. */}
                    {extra?.COMMIT_HASH ? (
                        <View style={styles.buildInfoRow}>
                            <Text style={styles.buildInfoLabel}>{t('settings.aboutCommitId')}</Text>
                            <ExternalLink href={`https://github.com/Privasys/identity-platform/commit/${extra.COMMIT_HASH}`}>
                                <Text style={styles.buildInfoLink}>{String(extra.COMMIT_HASH).slice(0, 7)}</Text>
                            </ExternalLink>
                        </View>
                    ) : (
                        row(t('settings.aboutCommitId'))
                    )}
                    {/* Legal identity. A company name and its registration read
                        the same in every language and are never translated. */}
                    {row(t('settings.aboutDeveloper'), 'Privasys Ltd')}
                    {row(t('settings.aboutRegistered'), 'England & Wales')}
                    {row(t('settings.aboutCompanyNo'), '16866500')}
                    <View style={styles.buildInfoRow}>
                        <Text style={styles.buildInfoLabel}>{t('settings.aboutWebsite')}</Text>
                        <ExternalLink href="https://privasys.org">
                            <Text style={styles.buildInfoLink}>privasys.org</Text>
                        </ExternalLink>
                    </View>
                </View>
            </ScrollView>
        </RNView>
    );
}
