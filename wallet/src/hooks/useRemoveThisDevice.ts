// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Remove this device from the holder's wallet: take it off the account (each
 * identity, the device list, its passkey and push target), then clear it.
 * Settings and the Devices screen both offer it.
 *
 * Offline, the device cannot sign its way off the account, and once cleared
 * it never could: the holder may clear it anyway, told that it still shows on
 * their other devices until it is removed there.
 *
 * With pinned wallet keys, this device signs its own removal from the holder
 * record first. When it cannot, the removal waits for the recovery phrase
 * (the screen shows the sheet this hook's `phrase` drives), whose root signs
 * it instead.
 *
 * Passkeys this device made for other websites live in its secure chip only
 * and go with it; the confirmation says so before anything happens.
 */

import { useRouter } from 'expo-router';
import { useState } from 'react';
import { Alert } from 'react-native';
import { useTranslation } from 'react-i18next';

import { removeThisPhone } from '@/services/device-flows';
import { HolderError, isApprovalCancelled } from '@/services/holder';
import { localWebsitePasskeyCount } from '@/services/website-passkeys';
import { wipeWallet } from '@/services/wipe';

/** privasys.id could not be reached: the wallet's own network error, or fetch's. */
function isOffline(e: any): boolean {
    return e?.reason === 'network' || /network request failed|could not be reached|offline|internet/i.test(String(e?.message ?? ''));
}

/**
 * What the screen renders for the phrase: when this device cannot sign its own
 * removal from the holder record (pinned wallet keys), the removal waits for
 * the recovery phrase, typed into a HolderPhraseSheet.
 */
export interface RemovePhrasePrompt {
    visible: boolean;
    busy: boolean;
    onCancel: () => void;
    onSubmit: (phrase: string) => void;
}

export function useRemoveThisDevice(): { confirm: () => void; busy: boolean; phrase: RemovePhrasePrompt } {
    const { t } = useTranslation();
    const router = useRouter();
    const [busy, setBusy] = useState(false);
    const [askPhrase, setAskPhrase] = useState(false);

    const clear = async () => {
        await wipeWallet();
        router.replace('/(tabs)');
    };

    const remove = async (phrase?: string) => {
        setBusy(true);
        try {
            try {
                await removeThisPhone(t('devices.removeThis'), phrase);
                setAskPhrase(false);
            } catch (e: any) {
                if (e instanceof HolderError && e.reason === 'needs-phrase') {
                    setAskPhrase(true);
                    return;
                }
                if (e instanceof HolderError && e.reason === 'wrong-phrase') {
                    Alert.alert(t('devices.phraseWrong'));
                    return;
                }
                setAskPhrase(false);
                if (!isOffline(e)) throw e;
                setBusy(false);
                Alert.alert(t('devices.removeOfflineTitle'), t('devices.removeOfflineBody'), [
                    { text: t('common.cancel'), style: 'cancel' },
                    {
                        text: t('devices.removeOfflineConfirm'),
                        style: 'destructive',
                        onPress: () => {
                            setBusy(true);
                            void clear().finally(() => setBusy(false));
                        },
                    },
                ]);
                return;
            }
            await clear();
        } catch (e: any) {
            // Face ID dismissed: nothing was removed, and nothing needs saying.
            if (isApprovalCancelled(e)) return;
            Alert.alert(t('devices.revokeFailed', { reason: e?.message ?? String(e) }));
        } finally {
            setBusy(false);
        }
    };

    // The website passkeys kept on this device only are lost with it: said with
    // their number, and only when there are any. Backed-up ones live on.
    const confirm = () =>
        void localWebsitePasskeyCount().then((n) =>
            Alert.alert(
                t('devices.removeThisTitle'),
                n > 0
                    ? `${t('devices.removeThisBody')}\n\n${t('devices.removeThisPasskeysCount', { count: n })}`
                    : t('devices.removeThisBody'),
                [
                    { text: t('common.cancel'), style: 'cancel' },
                    { text: t('devices.removeThisConfirm'), style: 'destructive', onPress: () => void remove() },
                ],
            ),
        );

    const phrase: RemovePhrasePrompt = {
        visible: askPhrase,
        busy,
        onCancel: () => setAskPhrase(false),
        onSubmit: (typed) => void remove(typed),
    };

    return { confirm, busy, phrase };
}
