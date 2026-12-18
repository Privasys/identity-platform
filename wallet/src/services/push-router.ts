// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What a notification does, by its type. Some do silent work whenever they
 * arrive (a deletion notice, a notification cleared on another phone, an
 * update from another phone). The others open a screen or a link: on arrival
 * only for what the holder is waiting on (opensAtOnce), otherwise on a tap.
 */

import type { Router } from 'expo-router';
import { AppState, Linking } from 'react-native';

import { DELETION_PUSH_TYPES, handleDeletionPush } from './account-deletion-events';
import { APP_FORM_TYPE } from './app-form';
import { APP_MESSAGE_TYPE, appMessageLink, readAppMessage } from './app-message';
import { APPROVAL_TYPE } from './approval';
import { pullRelay } from './device-sync';
import { driveRouteFor } from './drive-files';
import { fileDriveNotification } from './drive-share-push';
import { dismissHere, DISMISS_TYPE, notificationAnswered } from './notification-dismiss';
import { openPushData } from './push-key';
import { answerBindChallenge, carriesBindChallenge } from './push-bind';
import { getNotifications, opensAtOnce } from './push-notifications';
import { sweepTray } from './push-tray';
import { authRequestPayload } from './sign-in-push';

import { vaultBatchRouteName } from './vault-approval-batch';
import { dismissAppMessage, isSettled, loadSettled, readMessage, useAppMessagesStore } from '../stores/app-messages';
import { useAppLockStore } from '../stores/app-lock';
import { useDriveNotificationsStore } from '../stores/drive-notifications';
import { useGuardianRequestsStore } from '../stores/guardian-requests';
import { usePendingSignInsStore } from '../stores/pendingSignIns';
import { useVaultApprovalsStore } from '../stores/vaultApprovals';
import { isRouteActive } from '../utils/active-route';

type Data = Record<string, unknown>;
type Handler = (data: Data, router: Router) => Promise<void> | void;

export { authRequestPayload };

const text = (v: unknown): string => (typeof v === 'string' ? v : '');

/** A sign-in, or a live session extended to another enclave. */
function openConnect(data: Data, router: Router): void {
    const payload = authRequestPayload(data);
    if (!payload) return;
    // Kept until it ends, so Access can bring it back when another request
    // opens over it.
    const pending = usePendingSignInsStore.getState().remember(data, payload) ?? undefined;
    router.push({ pathname: '/connect', params: { payload, source: 'push', ...(pending ? { pending } : {}) } });
}

/**
 * A sign-in privasys.id notified every phone of the identity about. Opened
 * here, fetched with this phone's proof; one answered on another phone, or
 * over, is no longer there, and the holder is told so.
 */
async function openNotifiedSignIn(data: Data, router: Router): Promise<void> {
    // Loaded when a sign-in push arrives: the push keys, the words, the notice.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { notifiedPayload, openSignInPush } = require('./notified-sign-in') as typeof import('./notified-sign-in');
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { i18next } = require('@/i18n') as typeof import('@/i18n');
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { notify } = require('../stores/notice') as typeof import('../stores/notice');
    const n = await openSignInPush(data);
    if (!n) return;
    let payload: string | null = null;
    try {
        payload = await notifiedPayload(n);
    } catch (e) {
        console.warn('[notifications] could not read the sign-in', e);
    }
    if (!payload) {
        notify(i18next.t('appForm.gone'));
        return;
    }
    const p = JSON.parse(payload) as Record<string, unknown>;
    const pending =
        usePendingSignInsStore
            .getState()
            .remember({ type: 'auth-request', sessionId: n.ref, rpId: p.rpId, appHost: p.appHost, appName: p.appName, expiresAt: n.exp }, payload) ??
        undefined;
    router.push({ pathname: '/connect', params: { payload, source: 'push', ...(pending ? { pending } : {}) } });
}

/**
 * A Drive share request or decision. Filing is a convenience and opening the
 * screen is the point: a failure to file (a sealed payload this device cannot
 * open, storage refusing a write) never stops the tap, and the screen
 * reconciles against the drive's own list on open.
 */
async function openDriveShare(data: Data, router: Router): Promise<void> {
    try {
        await fileDriveNotification(data);
    } catch (e) {
        console.warn('[notifications] could not file drive notification', e);
    }
    // An approved request opens the item in the wallet's Drive. The Drive
    // screen follows it only from the Drive it attests.
    if (data.type === 'share-decision') {
        const decision = useDriveNotificationsStore.getState().decisions.slice(-1)[0];
        if (decision?.status === 'approved' && decision.tenantId && decision.nodeId) {
            router.push({
                pathname: '/drive',
                params: {
                    section: 'shared',
                    tenant: decision.tenantId,
                    node: decision.nodeId,
                    ...(typeof data.app_id === 'string' ? { from: data.app_id } : {}),
                },
            });
            return;
        }
    }
    // Already filed above, so an open list is showing it: pushing would only
    // stack a second copy of the same view.
    if (!isRouteActive('/drive-requests')) {
        router.push({ pathname: '/drive-requests', params: { source: 'push' } });
    }
}

/**
 * An app's message the holder answers in the wallet: an approval of one act,
 * or a form. It travels sealed in the push; filing it first lets its screen
 * open without waiting for the list, and the screen looks it up by the IdP's
 * id for it.
 */
function openAppMessage(pathname: '/approval' | '/app-form', what: string): Handler {
    return async (data, router) => {
        const id = text(data.message_id);
        if (!id) {
            router.navigate('/access');
            return;
        }
        // Already answered or dismissed on this phone: a replayed push.
        await loadSettled();
        if (isSettled(id)) {
            router.navigate('/access');
            return;
        }
        try {
            const m = await readMessage({
                id, type: String(data.type), kind: data.kind, app_id: data.app_id,
                app_name: typeof data.app_name === 'string' ? data.app_name : undefined,
                app_host: data.app_host, sealed: data.sealed, sealed_v2: data.sealed_v2,
                app_slug: data.app_slug, app_platform_host: data.app_platform_host,
            });
            if (m) useAppMessagesStore.getState().remember(m);
        } catch (e) {
            console.warn(`[notifications] could not read the ${what}`, e);
        }
        router.push({ pathname, params: { id } });
    };
}

/**
 * An app's message to read. Its link goes only to the host the platform named
 * for the app (app_host, beside the sealed payload, never inside it), and
 * opens straight there: the app is where the holder acts on it. Without a
 * usable link, Access lists the ones still waiting.
 */
async function openAppNotice(data: Data, router: Router): Promise<void> {
    const payload = await openPushData(data, APP_MESSAGE_TYPE);
    const kind = typeof data.kind === 'string' ? data.kind : undefined;
    const appHost = typeof data.app_host === 'string' ? data.app_host : undefined;
    const messageId = text(data.message_id);
    const path = readAppMessage(payload, kind).path;
    // Drive is the wallet's own storage: its links open the wallet's Drive
    // screen, not the browser.
    const driveRoute = await driveRouteFor(appHost, path, typeof data.app_id === 'string' ? data.app_id : undefined);
    if (driveRoute) {
        if (messageId) void dismissAppMessage(messageId);
        router.push(driveRoute);
        return;
    }
    const link = appMessageLink(appHost, path);
    if (link) {
        try {
            await Linking.openURL(link);
            if (messageId) void dismissAppMessage(messageId);
            return;
        } catch (e) {
            console.warn('[notifications] could not open the app message link', e);
        }
    }
    void useAppMessagesStore.getState().refresh();
    router.navigate('/access');
}

/**
 * An attested app asking for scoped authority over something the holder
 * owns. The push carries ONLY the nonce and where to fetch: everything that
 * matters, including the key being authorised, is learned inside the attested
 * channel, or a push could show a genuine identity while binding somebody
 * else's key.
 */
function openCapabilityRequest(data: Data, router: Router): void {
    const host = String(data.app_host ?? '');
    const nonce = String(data.nonce ?? '');
    if (!host || !nonce) return;
    router.push({ pathname: '/capability-request', params: { app_host: host, nonce } });
}

/**
 * Someone this holder protects is recovering their account. The push says
 * only that: whose, and which request, are listed by the IdP for the
 * guardian's own session on the Recovery screen, which puts these first and
 * asks the guardian to unlock when their session has lapsed.
 */
function openRecoveryRequest(_data: Data, router: Router): void {
    useGuardianRequestsStore.getState().remember();
    if (!isRouteActive('/account-recovery')) router.push('/account-recovery');
}

/** One approval for a list. The card fetches the list and verifies it against this id before showing a row. */
function openVaultBatch(data: Data, router: Router): void {
    const batchId = String(data.batch_id ?? '');
    if (!batchId) return;
    useVaultApprovalsStore.getState().rememberBatch(batchId);
    if (!isRouteActive(vaultBatchRouteName(batchId))) {
        router.push({ pathname: '/vault-approvals', params: { batch_id: batchId, source: 'push' } });
    }
}

/**
 * A role grant waiting on this holder's card. The screen lists every grant
 * waiting, so it is opened once, with this one highlighted.
 */
function openRoleGrant(data: Data, router: Router): void {
    const grant = String(data.grant ?? '');
    if (!grant || isRouteActive('/role-grants')) return;
    router.push({ pathname: '/role-grants', params: { grant } });
}

function openVaultApproval(data: Data, router: Router): void {
    const vaultOp = String(data.vault_op ?? '');
    // Remember the capability so the Home banner and the screen list it even
    // when the holder reaches the screen another way (missed banner,
    // foreground arrival).
    useVaultApprovalsStore.getState().remember(vaultOp);
    // Do NOT push when that screen is already up. It lists everything pending,
    // and remember() has just added this one, so a push adds no information
    // and one screen per notification: approving several promotes in a row
    // produced a stack of identical screens, each saying "nothing left to
    // approve" once its turn came, and a back press per approval to get home.
    if (!isRouteActive('/vault-approvals')) {
        router.push({ pathname: '/vault-approvals', params: { vault_op: vaultOp, source: 'push' } });
    }
}

/**
 * Attribute step-up: a relying party the holder already signed into asked for
 * MORE than the standing grant. The push carries only the capability; the
 * connect screen fetches the request from privasys.id (resolveSignIn).
 */
function openAttributeApproval(data: Data, router: Router): void {
    const approval = text(data.approval);
    if (!approval) return;
    const payload = JSON.stringify({ mode: 'attribute-step-up', approval });
    router.push({ pathname: '/connect', params: { payload, source: 'push' } });
}

/** Silent work, done whenever the notification arrives. */
const SILENT = new Map<string, Handler>([
    // Answered on another of the holder's phones: off this one too.
    [DISMISS_TYPE, async (data) => {
        if (typeof data.key === 'string') await dismissHere(data.key).catch(() => 0);
    }],
    // Another phone of the holder sent an update: fetch it.
    ['device-relay', async () => {
        await pullRelay().catch((e) => console.warn('[notifications] device relay failed', e));
    }],
]);
// An account deletion: the banner, a cancel from elsewhere, or the end. Each
// push carries only its type; what it means is read from privasys.id, and the
// wallet is never cleared on a push alone.
for (const type of DELETION_PUSH_TYPES) {
    SILENT.set(type, async () => {
        await handleDeletionPush(type).catch((e) => console.warn('[notifications] account deletion', e));
    });
}

/** What opens a screen or a link. */
const OPENS = new Map<string, Handler>([
    ['sign-in', openNotifiedSignIn],
    ['auth-request', openConnect],
    ['voucher-request', openConnect],
    ['attribute-approval', openAttributeApproval],
    ['vault-approval', openVaultApproval],
    ['vault-approval-batch', openVaultBatch],
    ['role-grant', openRoleGrant],
    ['capability-request', openCapabilityRequest],
    ['recovery-request', openRecoveryRequest],
    ['share-request', openDriveShare],
    ['share-decision', openDriveShare],
    [APPROVAL_TYPE, openAppMessage('/approval', 'approval')],
    [APP_FORM_TYPE, openAppMessage('/app-form', 'app form')],
    [APP_MESSAGE_TYPE, openAppNotice],
]);

/**
 * Whether a push opens a screen that needs no unlock (services/app-lock
 * lockExempt): an app's approval, or the vault's approvals.
 */
export function opensExempt(data: Data): boolean {
    switch (data?.type) {
        case 'vault-approval':
            return true;
        case 'vault-approval-batch':
            return text(data.batch_id) !== '';
        case APPROVAL_TYPE:
            return text(data.message_id) !== '';
        default:
            return false;
    }
}

/** Handle a notification, received (tapped false) or tapped. */
export async function dispatchPush(data: Data, router: Router, tapped: boolean): Promise<void> {
    // Any notification may carry privasys.id's request that this phone show
    // its push token is its own. Answered beside whatever the notification is
    // about, never in its place.
    if (carriesBindChallenge(data)) {
        void answerBindChallenge(data).catch((e) => console.warn('[notifications] push binding failed', e));
    }
    const type = typeof data?.type === 'string' ? data.type : '';
    const silent = SILENT.get(type);
    if (silent) {
        await silent(data, router);
        return;
    }
    if (!tapped && !opensAtOnce(data)) return;
    // Before its screen is reached (an app's approval is read over the
    // network first): the lock must not ask for Face ID meanwhile.
    if (opensExempt(data)) useAppLockStore.getState().waitForPush();
    await OPENS.get(type)?.(data, router);
}

let started = false;

/**
 * Listen for notifications, once per process however many screens use the
 * push hook: each listener set would otherwise handle one notification again,
 * and the cold-start response, which stays the same all session, would open
 * its screen on every mount.
 */
export async function startPushHandling(router: Router): Promise<void> {
    if (started) return;
    started = true;
    const Notifications = await getNotifications();

    // Cold start: a wallet launched by a tap has the response queued, and the
    // response listener may register too late to receive it, so it is read
    // here. The lock waits from start until it has been: unless it opens a
    // screen that needs no unlock, whose dispatch keeps the lock waiting,
    // the wait ends once it has been looked for.
    let launchExempt = false;
    try {
        const initial = await Notifications.getLastNotificationResponseAsync();
        const data = initial?.notification.request.content.data as Data | undefined;
        if (data) {
            launchExempt = opensExempt(data);
            // Deferred one tick so the router is mounted first.
            setTimeout(() => void dispatchPush(data, router, true), 0);
            void notificationAnswered(data);
        }
    } catch (e) {
        console.warn('[notifications] getLastNotificationResponseAsync failed', e);
    }
    if (!launchExempt) useAppLockStore.getState().endPushWait();

    Notifications.addNotificationReceivedListener((n) => {
        const data = n.request.content.data as Data | undefined;
        if (data) void dispatchPush(data, router, false);
    });
    Notifications.addNotificationResponseReceivedListener((response) => {
        const data = response.notification.request.content.data as Data | undefined;
        if (!data) return;
        void dispatchPush(data, router, true);
        void notificationAnswered(data);
    });

    // Pending requests the holder never tapped: the tray now (the wallet just
    // came up) and whenever it returns to the front.
    void sweepTray();
    AppState.addEventListener('change', (state) => {
        if (state === 'active') {
            void sweepTray();
            void pullRelay().catch(() => undefined);
        }
    });
}
