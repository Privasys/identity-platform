// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in with an app's own passkeys: privasys.id does not know the request,
 * so the host on the screen is all there is to go by, and the note says so.
 */

import { useTranslation } from 'react-i18next';
import { StyleSheet, View as RNView } from 'react-native';

import { Text, usePalette } from '@/components/Themed';
import type { QRPayload } from '@/services/sign-in-payload';

export function OwnPasskeysNote({ qr }: { qr: QRPayload }) {
    const { t } = useTranslation();
    const p = usePalette();
    if (!qr.ownPasskeys) return null;
    return (
        <RNView style={[styles.box, { backgroundColor: p.warnBg, borderColor: p.warnBorder }]} testID="own-passkeys-note">
            <Text style={[styles.text, { color: p.warnText }]}>{t('connect.ownPasskeysNote')}</Text>
        </RNView>
    );
}

const styles = StyleSheet.create({
    box: { alignSelf: 'stretch', paddingVertical: 10, paddingHorizontal: 14, borderRadius: 10, borderWidth: 1, marginBottom: 16 },
    text: { fontSize: 14, lineHeight: 20 },
});
