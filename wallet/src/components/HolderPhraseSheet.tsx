// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Asks for the recovery phrase when this device cannot sign a change to the
 * holder record itself (pinned wallet keys), so the phrase's root signs it.
 * The phrase is held only in this sheet's state while it is open, and is
 * cleared when the sheet closes.
 */

import { useEffect, useMemo, useState } from 'react';
import { ActivityIndicator, KeyboardAvoidingView, Modal, Platform, Pressable, StyleSheet, TextInput, View as RNView } from 'react-native';
import { useTranslation } from 'react-i18next';

import { Text, usePalette, type Palette } from '@/components/Themed';

export interface HolderPhraseSheetProps {
    visible: boolean;
    busy?: boolean;
    onCancel: () => void;
    onSubmit: (phrase: string) => void;
}

export function HolderPhraseSheet({ visible, busy, onCancel, onSubmit }: HolderPhraseSheetProps) {
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const [phrase, setPhrase] = useState('');

    useEffect(() => {
        if (!visible) setPhrase('');
    }, [visible]);

    const submit = () => {
        const typed = phrase.trim();
        if (typed) onSubmit(typed);
    };

    return (
        <Modal visible={visible} transparent animationType="fade" onRequestClose={onCancel}>
            <KeyboardAvoidingView style={styles.backdrop} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
                <RNView style={styles.sheet} testID="holder-phrase-sheet">
                    <Text style={styles.title}>{t('devices.phraseTitle')}</Text>
                    <Text style={styles.body}>{t('devices.phraseBody')}</Text>
                    <TextInput
                        style={styles.input}
                        value={phrase}
                        onChangeText={setPhrase}
                        placeholder={t('recover.phrasePlaceholder')}
                        placeholderTextColor={p.textMuted}
                        accessibilityLabel={t('recover.recoveryPhrase')}
                        multiline
                        autoCapitalize="none"
                        autoCorrect={false}
                        autoComplete="off"
                        spellCheck={false}
                        secureTextEntry={false}
                        editable={!busy}
                        autoFocus
                    />
                    <RNView style={styles.buttons}>
                        <Pressable onPress={onCancel} disabled={busy} hitSlop={8}>
                            <Text style={styles.cancel}>{t('common.cancel')}</Text>
                        </Pressable>
                        {busy ? (
                            <ActivityIndicator color={p.action} />
                        ) : (
                            <Pressable onPress={submit} hitSlop={8}>
                                <Text style={styles.confirm}>{t('common.continue')}</Text>
                            </Pressable>
                        )}
                    </RNView>
                </RNView>
            </KeyboardAvoidingView>
        </Modal>
    );
}

const makeStyles = (p: Palette) =>
    StyleSheet.create({
        backdrop: { flex: 1, justifyContent: 'center', padding: 24, backgroundColor: 'rgba(0,0,0,0.45)' },
        sheet: { backgroundColor: p.card, borderRadius: 16, padding: 20 },
        title: { fontSize: 17, fontWeight: '700', color: p.textPrimary, marginBottom: 6 },
        body: { fontSize: 13.5, lineHeight: 19, color: p.textSecondary, marginBottom: 14 },
        input: {
            borderWidth: 1,
            borderColor: p.border,
            borderRadius: 10,
            paddingHorizontal: 12,
            paddingVertical: 10,
            minHeight: 110,
            fontSize: 16,
            color: p.textPrimary,
            textAlignVertical: 'top',
        },
        buttons: { flexDirection: 'row', justifyContent: 'flex-end', alignItems: 'center', gap: 24, marginTop: 18 },
        cancel: { fontSize: 15, color: p.textSecondary },
        confirm: { fontSize: 15, fontWeight: '700', color: p.action },
    });
