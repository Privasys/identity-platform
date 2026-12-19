// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import { t } from '../i18n/full';

/** What a cancelled popup reads as: the ceremony recognises it. */
export const CANCELLED = 'Authentication cancelled';

/**
 * How a popup the page opened for a headless gate ended, in this frame's own
 * words: the page's text is never shown. A cancel stays the cancel the
 * ceremony recognises.
 */
export function popupFailure(error: unknown): string {
    if (error === undefined || error === null || error === '' || error === CANCELLED) return CANCELLED;
    if (typeof error === 'string' && error.startsWith('Popup blocked')) return t('gate.popup-blocked');
    return t('gate.social-failed');
}
