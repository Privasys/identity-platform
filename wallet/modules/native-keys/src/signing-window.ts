// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * When the holder last passed a biometric the next signature may ride. One
 * verification covers the signatures of the minute after it (NativeKeysModule),
 * and those show nothing, so a screen that counts on the prompt to ask the
 * holder has to ask some other way.
 *
 * Marked by `sign` and `authenticateForSigning` themselves, so no caller can
 * open the window unnoticed.
 */

const SIGNING_WINDOW_MS = 60_000;
let verifiedAt: number | null = null;

export function markVerified(): void {
    verifiedAt = Date.now();
}

/** Whether a signature now may go through without asking the holder. */
export function signsSilently(): boolean {
    // A few seconds over, so it never ends before the window itself does.
    return verifiedAt != null && Math.abs(Date.now() - verifiedAt) < SIGNING_WINDOW_MS + 5_000;
}
