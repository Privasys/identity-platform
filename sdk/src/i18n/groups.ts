// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * Which words the page draws. The frame draws the gate and the approvals; the
 * page's copy of the SDK draws its screens, the reconnect card, their buttons
 * and the terms line. The page carries only its own words, and gets them in
 * the person's language from the frame.
 */

/** The screens the page draws (screen-copy.ts names the same list). */
export const PAGE_SCREENS: readonly string[] = Object.freeze([
    'new-version', 'platform', 'expired', 'invalid', 'first', 'spend', 'waiting',
    'not-approved', 'unreachable', 'restoring', 'busy', 'not-responding',
    'signed-out', 'signed-in-again', 'update-needed', 'no-credits', 'signin-unavailable',
]);

const PAGE_GROUPS = new Set([...PAGE_SCREENS, 'reconnect-prompt', 'legal']);

/** Whether the page draws the words of `key`: a button's word (no group), or
 *  a key of a page group. */
export function isPageKey(key: string): boolean {
    const dot = key.indexOf('.');
    return dot < 0 || PAGE_GROUPS.has(key.slice(0, dot));
}
