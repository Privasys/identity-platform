// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Telling privasys.id this phone's push token: once at start when the wallet
 * holds a live session, after each sign-in with that identity's session, and
 * again when the holder changes what the phone wants (the number on its icon).
 */

import * as Device from 'expo-device';
import { Platform } from 'react-native';

import { mainAccountUserId, myDeviceTag } from './devices';
import { mainAccountSealPub } from './notify-seal';
import { getPrivasysAccount } from './privasys-id';
import { registrationProof, repeatWhenBound } from './push-bind';
import { pushPublicKeyFor, replacePushKey } from './push-key';
import { getNotifications } from './push-notifications';
import { getPushToken, setPushToken } from './push-token';
import { useSettingsStore } from '../stores/settings';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/**
 * Register the wallet's Expo push token with the IdP under a given wallet
 * session's identity. Called after each sign-in with that identity's session,
 * so every identity that owns vault keys can be pushed, without the IdP
 * learning any link between identities it does not already have.
 */
export async function registerPushTokenWithIdp(
    walletSessionToken: string,
    expoPushToken: string,
    encPub: string,
    /** The IdP user id the session is for: names this phone's target on it. */
    userId: string,
    /** Set on the repeat made after a challenge, which is not repeated again. */
    repeating = false,
    /** The push key to register instead of this identity's current one (a
     *  replacement, registered before the old key is retired). */
    xwingPubOverride?: string,
): Promise<void> {
    // The device tag keeps one target per phone; without one the registration
    // stands untagged.
    let deviceTag = '';
    try {
        deviceTag = await myDeviceTag(userId);
    } catch {
        /* registers untagged */
    }
    // The proof that this token is this phone's (services/push-bind). Without
    // it the registration stands, unbound.
    let proof: Awaited<ReturnType<typeof registrationProof>> | Record<string, never> = {};
    try {
        proof = await registrationProof(expoPushToken, userId);
    } catch {
        /* registers unbound */
    }
    // Whether this device wants its icon's number sent with its pushes. Not
    // said before the settings are read: privasys.id then keeps what it last
    // heard.
    const settings = useSettingsStore.getState();
    const badge = settings.hydrated ? { badge: settings.iconBadge } : {};
    // This phone's X-Wing push key for this identity (services/push-key):
    // once privasys.id holds it, every payload to this phone is sealed to it
    // alone. It belongs to a phone, so it goes only with the device tag.
    if (xwingPubOverride && !deviceTag) throw new Error("a push key needs this phone's device tag");
    let xwingPub = '';
    if (deviceTag) {
        try {
            xwingPub = xwingPubOverride ?? (await pushPublicKeyFor(userId));
        } catch (e) {
            console.warn('[notifications] no push key on this phone', e);
        }
    }
    const post = (withKey: boolean) =>
        fetch(`${IDP_BASE}/push-token`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer wallet:${walletSessionToken}`,
            },
            // enc_pub is this account's X25519 notification-sealing key, derived
            // from the seed (services/notify-seal), for privasys.id versions and
            // phones without X-Wing; it replaces the one it holds (empty keeps
            // it). device_tag keeps one target per phone of the holder; every
            // phone is notified.
            body: JSON.stringify({
                push_token: expoPushToken,
                enc_pub: encPub,
                ...(deviceTag ? { device_tag: deviceTag } : {}),
                ...(withKey && xwingPub ? { xwing_pub: xwingPub } : {}),
                ...proof,
                ...badge,
            }),
        });
    let res = await post(true);
    // privasys.id refuses a push key for a phone whose passkey it has not seen
    // on this tag (403), or one it does not know yet (400, an older version):
    // the token is still registered, without the key. A replacement must not
    // fall back: the old key would be retired while privasys.id still uses it.
    if (xwingPub && (res.status === 403 || res.status === 400)) {
        if (xwingPubOverride) throw new Error(`privasys.id refused the new push key (${res.status})`);
        console.warn(`[notifications] push key not accepted (${res.status}); registered without it`);
        res = await post(false);
    }
    if (!res.ok) {
        throw new Error(`register push token failed (${res.status})`);
    }
    // Unbound: privasys.id is sending this phone a challenge, or has one out.
    // Once it is answered the registration is made again, signed.
    if (!repeating) {
        const bound = await res
            .json()
            .then((b: { bound?: boolean }) => b?.bound === true)
            .catch(() => false);
        if (!bound) {
            repeatWhenBound(userId, () => registerPushTokenWithIdp(walletSessionToken, expoPushToken, encPub, userId, true, xwingPubOverride));
        }
    }
}

/**
 * Register the token under the wallet's own privasys.id session, with the
 * main account's notification-sealing key so app notifications (Drive share
 * requests) can carry sealed payloads. Every registration sends the key the
 * seed derives, so privasys.id always seals to it. Best effort, and only with
 * a session still valid: a cold start often holds a stored but expired one,
 * which privasys.id refuses. The next sign-in registers with a fresh session.
 */
async function registerWithWalletSession(token: string): Promise<void> {
    const account = getPrivasysAccount();
    if (!account?.sessionToken) return;
    if (!account.sessionExpiresAt || Date.now() >= account.sessionExpiresAt) return;
    try {
        await registerPushTokenWithIdp(account.sessionToken, token, mainAccountSealPub(), mainAccountUserId(account.userId));
    } catch (e) {
        console.warn('[notifications] register push token with IdP failed', e);
    }
}

/**
 * Replace the main account's push key on this phone (Settings, Replace key):
 * the new key is registered with privasys.id first, and the old one retired
 * only once it has it, so no push falls between them. Needs a live session;
 * throws when there is none or privasys.id refuses.
 */
export async function replaceMainPushKey(): Promise<void> {
    const token = getPushToken();
    const account = getPrivasysAccount();
    if (!token) throw new Error('this phone has no push token');
    if (!account?.sessionToken || !account.sessionExpiresAt || Date.now() >= account.sessionExpiresAt) {
        throw new Error('no live session');
    }
    const userId = mainAccountUserId(account.userId);
    await replacePushKey(userId, (pub) =>
        registerPushTokenWithIdp(account.sessionToken!, token, mainAccountSealPub(), userId, false, pub),
    );
}

/** Tell privasys.id again what this device wants (the number on its icon),
 *  when the wallet holds a live session. Otherwise the next sign-in does. */
export async function registerPushTokenAgain(): Promise<void> {
    const token = getPushToken();
    if (token) await registerWithWalletSession(token);
}

let started = false;

/**
 * Ask for permission to notify, read this phone's token, and register it.
 * Once per process; nothing on a simulator or the web.
 */
export async function registerForPushNotifications(ask = true): Promise<void> {
    if (started) return;
    started = true;
    if (Platform.OS === 'web' || !Device.isDevice) return;
    try {
        const Notifications = await getNotifications();
        if (Platform.OS === 'android') {
            // Before the token: a channel is what lets Android show anything.
            await Notifications.setNotificationChannelAsync('default', {
                name: 'default',
                importance: Notifications.AndroidImportance.MAX,
            });
        }

        const { status: existingStatus } = await Notifications.getPermissionsAsync();
        let finalStatus = existingStatus;
        // Asked once at start; a later try only checks whether the holder has
        // since allowed notifications, so a refusal is not asked again each time.
        if (existingStatus !== 'granted' && ask) {
            const { status } = await Notifications.requestPermissionsAsync();
            finalStatus = status;
        }
        if (finalStatus !== 'granted') {
            // Nothing reaches this phone, and no app can register it, until
            // the holder allows notifications in the phone's settings. Said in
            // the log, which a tester's export showed nothing of (2026-12-01).
            console.warn(`[PUSH] notifications are not allowed (${finalStatus}): this phone gets no push and registers no push target`);
            started = false;
            return;
        }

        const token = (await Notifications.getExpoPushTokenAsync()).data;
        console.log('[PUSH] push token obtained');
        setPushToken(token);
        // Tell the IdP our token so it can push vault approvals to this owner.
        void registerWithWalletSession(token);
    } catch (e: any) {
        // No token (Google Play services, the network): tried again when the
        // wallet next comes to the front, instead of never in this session.
        console.warn('[PUSH] could not get a push token; trying again later:', e?.message ?? e);
        started = false;
    }
}
