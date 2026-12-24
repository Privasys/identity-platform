// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import * as SecureStore from '@/utils/storage';

/**
 * Stores of features the wallet no longer has. Deleted at start-up and by the
 * wipe, so a phone that updated does not keep what they held.
 *
 * - `v1-drive-notifications`: the Drive requests screen's list, which held
 *   the names and emails people presented when asking for a file. Drive now
 *   sends its requests as app forms, answered from Access.
 */
const RETIRED_STORES = ['v1-drive-notifications'];

export async function forgetRetiredStores(): Promise<void> {
    await Promise.all(RETIRED_STORES.map((k) => SecureStore.deleteItemAsync(k)));
}
