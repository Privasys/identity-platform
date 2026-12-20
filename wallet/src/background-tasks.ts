// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What the wallet does on a push while it is closed or in the background.
 *
 * Imported first by the entry (entry.ts): iOS and Android wake the app for a
 * silent push by loading the bundle without drawing anything, and a task must be
 * defined in that first pass to run. Kept small for that reason.
 *
 * One job: a notification answered on another of the holder's phones is
 * removed here (services/notification-dismiss).
 */

import * as Notifications from 'expo-notifications';
import * as TaskManager from 'expo-task-manager';
import { Platform } from 'react-native';

import { backgroundPushData, dismissFromPush, DISMISS_TYPE } from './services/notification-dismiss';

export const NOTIFICATION_TASK = 'privasys-notification';

if (Platform.OS !== 'web') {
    TaskManager.defineTask(NOTIFICATION_TASK, async ({ data }) => {
        const push = backgroundPushData(data);
        if (push?.type !== DISMISS_TYPE) {
            return Notifications.BackgroundNotificationTaskResult.NoData;
        }
        try {
            const n = await dismissFromPush(push);
            return n > 0
                ? Notifications.BackgroundNotificationTaskResult.NewData
                : Notifications.BackgroundNotificationTaskResult.NoData;
        } catch {
            return Notifications.BackgroundNotificationTaskResult.Failed;
        }
    });
    Notifications.registerTaskAsync(NOTIFICATION_TASK).catch((e) =>
        console.warn('[notifications] background task not registered', e),
    );
}
