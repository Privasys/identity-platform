// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * What `npm run i18n` writes, from en-GB.json and the packs: the page's
 * English (en-GB.page.json), the manifest that pins every pack by its digest
 * (manifest.ts), and the bytes each pack is served as. Pure, so the test can
 * run it too and fail on anything stale.
 */

import { isPageKey } from '../src/i18n/groups';
import { FALLBACK_LOCALE, LOCALES } from '../src/i18n/locales';
import { checkPack, packBytes, type Catalogue } from '../src/i18n/pack';

export interface I18nBuild {
    /** Contents of src/i18n/en-GB.page.json. */
    pageJson: string;
    /** Contents of src/i18n/manifest.ts. */
    manifestTs: string;
    version: string;
    /** Each pack's served bytes, by tag. */
    served: Record<string, string>;
}

export function buildI18n(en: Catalogue, packs: Record<string, unknown>, sha256: (s: string) => string): I18nBuild {
    const page: Record<string, string> = {};
    for (const k of Object.keys(en)) if (isPageKey(k)) page[k] = en[k];
    const pageJson = JSON.stringify(page, null, 4) + '\n';

    const served: Record<string, string> = {};
    const digests: Record<string, string> = {};
    for (const tag of Object.keys(packs).sort()) {
        if (!LOCALES.includes(tag) || tag === FALLBACK_LOCALE) throw new Error(`packs/${tag}.json: not a language of the list`);
        const problems: string[] = [];
        const checked = checkPack(packs[tag], en, problems);
        if (!checked) throw new Error(`packs/${tag}.json: ${problems.join('; ')}`);
        served[tag] = packBytes(checked, en);
        digests[tag] = sha256(served[tag]);
    }
    const tags = Object.keys(digests);
    const version = tags.length ? sha256(tags.map((t) => `${t} ${digests[t]}\n`).join('')).slice(0, 16) : '';
    const manifestTs = [
        '// Copyright (c) Privasys. All rights reserved.',
        '// Licensed under the GNU Affero General Public License v3.0.',
        '',
        '// Made by `npm run i18n` from src/i18n/packs: do not edit. The frame loads',
        '// a pack only when its SHA-256 is the one pinned here.',
        '',
        '/** The packs\' version: their path is /i18n/sdk/<version>/<tag>.json. */',
        `export const PACKS_VERSION = ${JSON.stringify(version)};`,
        '',
        '/** Each pack\'s SHA-256 (hex), by tag. */',
        'export const PACK_DIGESTS: Readonly<Record<string, string>> = Object.freeze({',
        ...tags.map((t) => `    ${JSON.stringify(t)}: ${JSON.stringify(digests[t])},`),
        '});',
        '',
    ].join('\n');
    return { pageJson, manifestTs, version, served };
}
