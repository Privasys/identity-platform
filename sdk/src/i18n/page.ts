// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The English words the page's copy of the SDK draws (groups.ts says which).
 * en-GB.page.json is made from en-GB.json by `npm run i18n`; a test fails
 * when it is stale. The frame sends the same keys in the person's language.
 */

import EN_GB_PAGE_JSON from './en-GB.page.json';
import { setBase } from './index';

/** The page's English words. */
export const EN_GB_PAGE: Readonly<Record<string, string>> = Object.freeze({ ...EN_GB_PAGE_JSON });
setBase(EN_GB_PAGE);

export * from './index';
