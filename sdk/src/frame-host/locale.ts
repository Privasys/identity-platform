// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * privasys:locale: the page names its language (a tag, or null for the
 * browser's). The frame uses it, draws an open gate again, and sends the
 * page the words the page draws, in the language now in use, so the page's
 * copy of the SDK carries no packs of its own.
 */

import { pageTexts, useLocale } from '../i18n/load';
import { relocaliseGate } from './ceremony';
import type { MessageContext } from './router';

export async function onLocale({ e, data }: MessageContext): Promise<void> {
    const locale = await useLocale(typeof data.locale === 'string' ? data.locale : undefined);
    relocaliseGate();
    (e.source as Window | null)?.postMessage({ type: 'privasys:texts', locale, texts: pageTexts() }, e.origin);
}
