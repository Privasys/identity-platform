// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The frame's language: the page's choice (a tag, never words), else the
 * browser's, else English. A pack comes from this origin only, and is used
 * only when its SHA-256 is the one pinned in this bundle and it passes the
 * pack check; anything else leaves the words in English.
 */

import { EN_GB, currentLocale, lookup, setCatalogue } from './full';
import { isPageKey } from './groups';
import { FALLBACK_LOCALE, negotiate } from './locales';
import { PACKS_VERSION, PACK_DIGESTS } from './manifest';
import { checkPack, type Catalogue } from './pack';

/** How long a pack may take before the words stay English. */
export const PACK_TIMEOUT_MS = 5_000;

const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/** The packs this bundle trusts: their version and each one's SHA-256. */
export interface PackPins {
    version: string;
    digests: Readonly<Record<string, string>>;
}

const PINS: PackPins = { version: PACKS_VERSION, digests: PACK_DIGESTS };
const loaded = new Map<string, Catalogue>();
let warned = false;
let seq = 0;

/** The language for what the page asked: its tag when it gave a string,
 *  else the browser's languages. Always an entry of the locale list. */
export function resolveLocale(requested: unknown, nav: { languages?: readonly string[]; language?: string } = globalThis.navigator ?? {}): string {
    if (typeof requested === 'string') return negotiate(requested);
    return negotiate(nav.languages?.length ? [...nav.languages] : [nav.language ?? '']);
}

async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Fetch and check one pack; null on any failure. `tag` is a list entry with
 *  a pinned digest. */
export async function fetchPack(tag: string, fetcher: typeof fetch = fetch, pins: PackPins = PINS): Promise<Catalogue | null> {
    const cached = loaded.get(tag);
    if (cached) return cached;
    if (!own(pins.digests, tag)) return null;
    const url = `${globalThis.location.origin}/i18n/sdk/${pins.version}/${tag}.json`;
    const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = setTimeout(() => ctl?.abort(), PACK_TIMEOUT_MS);
    try {
        const res = await fetcher(url, { credentials: 'omit', cache: 'force-cache', redirect: 'error', ...(ctl ? { signal: ctl.signal } : {}) });
        if (!res.ok) return null;
        const bytes = await res.arrayBuffer();
        if (await sha256Hex(bytes) !== pins.digests[tag]) return null;
        const pack = checkPack(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), EN_GB);
        if (pack) loaded.set(tag, pack);
        return pack;
    } catch {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Use the language for `requested` (see {@link resolveLocale}) and say which
 * is in use: the tag, or en-GB when its pack is missing or fails a check.
 * A later call wins over an earlier one still loading.
 */
export async function useLocale(requested: unknown, fetcher: typeof fetch = fetch, pins: PackPins = PINS): Promise<string> {
    const mine = ++seq;
    const tag = resolveLocale(requested);
    let pack: Catalogue | null = null;
    if (tag !== FALLBACK_LOCALE && own(pins.digests, tag)) {
        pack = await fetchPack(tag, fetcher, pins);
        if (!pack && !warned) {
            warned = true;
            console.warn(`[privasys] the ${tag} words could not be loaded or checked; the sign-in stays in English`);
        }
    }
    if (mine === seq) {
        setCatalogue(pack, tag);
        if (typeof document !== 'undefined') document.documentElement.lang = currentLocale();
    }
    return mine === seq ? currentLocale() : tag;
}

/** The words the page draws, in the language in use, for the page's copy. */
export function pageTexts(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const k of Object.keys(EN_GB)) if (isPageKey(k)) out[k] = lookup(k)!;
    return out;
}

/** For tests: forget loaded packs and the warning. */
export function resetLocaleState(): void {
    loaded.clear();
    warned = false;
    setCatalogue(null);
}
