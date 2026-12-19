// The SDK's languages (plans/auth-sdk-i18n.md, step 2): the page names a tag
// and only a tag of the list is ever used; a pack is used only when its
// digest is pinned and it passes the pack check, else the words stay
// English; the page's own words come from the frame, checked the same way.
// Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { EN_GB, currentLocale, setCatalogue, t, tParts } from '../src/i18n/full';
import { EN_GB_PAGE } from '../src/i18n/page';
import { HIDDEN_RANGES, hasHiddenChars } from '../src/i18n/hidden-chars';
import { PAGE_SCREENS, isPageKey } from '../src/i18n/groups';
import { FALLBACK_LOCALE, LOCALES, negotiate } from '../src/i18n/locales';
import { checkPack, packBytes, placeholders } from '../src/i18n/pack';
import { pageTexts, resetLocaleState, resolveLocale, useLocale, type PackPins } from '../src/i18n/load';
import { buildI18n } from '../scripts/i18n-build';
import { SCREEN_IDS } from '../src/client/screen-copy';
import { CANCELLED, popupFailure } from '../src/frame-host/popup-failure';
import { el } from '../src/ui/dom';

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
(globalThis as any).location = { origin: 'https://idp.test' };

// ── the list and negotiation ─────────────────────────────────────────────

test('the list is the wallet\'s languages, and Russian', () => {
    const wallet = readFileSync('../wallet/src/i18n/locales.ts', 'utf8');
    const tags = [...wallet.matchAll(/\{ tag: '([^']+)'/g)].map((m) => m[1]);
    assert.ok(tags.length >= 25, 'read the wallet\'s list');
    for (const tag of tags) assert.ok(LOCALES.includes(tag), `${tag} is on the SDK's list`);
    assert.deepEqual(LOCALES.filter((l) => !tags.includes(l)).filter((l) => l !== 'ru'), [], 'nothing else but Russian');
    assert.ok(LOCALES.includes('ru'));
    assert.equal(LOCALES[0], FALLBACK_LOCALE);
});

test('negotiate: exact, by language, else English; only list entries come out', () => {
    assert.equal(negotiate('fr'), 'fr');
    assert.equal(negotiate('de-AT'), 'de');
    assert.equal(negotiate('pt-BR'), 'pt');
    assert.equal(negotiate('pt_BR'), 'pt');
    assert.equal(negotiate('en-US'), 'en-GB');
    assert.equal(negotiate('EN-gb'), 'en-GB');
    assert.equal(negotiate('ru-RU'), 'ru');
    assert.equal(negotiate('cy'), 'cy');
    assert.equal(negotiate('ja'), 'en-GB');
    assert.equal(negotiate(['ja', 'nl-BE', 'fr']), 'nl');
    for (const junk of ['../fr', 'fr/../de', '__proto__', 'constructor', 'toString', 'hasOwnProperty', '', ' fr', 'fr ', 'f', '<script>', 'fr-<x>', 'x'.repeat(40), 'fr-' + 'a'.repeat(40)]) {
        assert.equal(negotiate(junk), 'en-GB', JSON.stringify(junk));
    }
    for (const junk of [null, undefined, 42, {}, { length: 1, 0: 'fr' }, ['__proto__'], [null, 7]]) {
        assert.equal(negotiate(junk), 'en-GB', String(junk));
    }
    // Whatever goes in, an entry of the list comes out.
    for (const s of ['fr-CA', 'de-CH-1996', 'sr-Latn-RS', 'zh-Hant', 'i-klingon', 'en-GB-oed', 'x-private']) {
        assert.ok(LOCALES.includes(negotiate(s)), s);
    }
});

test('the frame: the page\'s tag when it gave one, else the browser\'s', () => {
    assert.equal(resolveLocale('fr', { languages: ['de'] }), 'fr');
    assert.equal(resolveLocale('ja', { languages: ['de'] }), 'en-GB', 'the page chose; it is not overruled');
    assert.equal(resolveLocale(undefined, { languages: ['ja', 'de-DE'] }), 'de');
    assert.equal(resolveLocale(null, { languages: [], language: 'it-IT' }), 'it');
    assert.equal(resolveLocale(7, {}), 'en-GB');
});

// ── which words the page draws ───────────────────────────────────────────

test('the page draws exactly its screens\' words, and they are made from en-GB.json', () => {
    assert.deepEqual([...PAGE_SCREENS], [...SCREEN_IDS]);
    const page = Object.keys(EN_GB).filter(isPageKey);
    assert.deepEqual(Object.keys(EN_GB_PAGE), page);
    for (const k of page) assert.equal(EN_GB_PAGE[k], EN_GB[k]);
    assert.ok(!page.some((k) => k.startsWith('gate.') || k.startsWith('approvals.')), 'the gate\'s words stay in the frame');
});

test('en-GB.page.json and manifest.ts are not stale', () => {
    const packs: Record<string, unknown> = {};
    for (const f of readdirSync('src/i18n/packs').filter((n) => n.endsWith('.json'))) {
        packs[f.slice(0, -5)] = JSON.parse(readFileSync(join('src/i18n/packs', f), 'utf8'));
    }
    const b = buildI18n(EN_GB, packs, sha256);
    const read = (p: string): string => readFileSync(p, 'utf8').replace(/\r\n/g, '\n');
    assert.equal(read('src/i18n/en-GB.page.json'), b.pageJson, 'run npm run i18n');
    assert.equal(read('src/i18n/manifest.ts'), b.manifestTs, 'run npm run i18n');
});

test('the build pins each pack by the digest of the bytes it is served as', () => {
    const fr = { ...EN_GB, 'gate.or': 'ou' };
    const b = buildI18n(EN_GB, { fr }, sha256);
    assert.equal(b.served.fr, packBytes(checkPack(fr, EN_GB)!, EN_GB));
    assert.match(b.manifestTs, new RegExp(`"fr": "${sha256(b.served.fr)}"`));
    assert.match(b.version, /^[0-9a-f]{16}$/);
    assert.throws(() => buildI18n(EN_GB, { fr: { ...fr, 'gate.or': 'ou‮' } }, sha256), /hidden/);
    assert.throws(() => buildI18n(EN_GB, { xx: fr }, sha256), /not a language/);
    assert.throws(() => buildI18n(EN_GB, { 'en-GB': fr }, sha256), /not a language/);
    assert.equal(buildI18n(EN_GB, {}, sha256).version, '');
});

// ── the pack check ───────────────────────────────────────────────────────

test('the hidden characters are the wallet\'s: Cc, Cf, Zl, Zp and lone surrogates', () => {
    const re = /^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]$/u;
    const inList = (cp: number): boolean => HIDDEN_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi);
    const differ: string[] = [];
    for (let cp = 0; cp <= 0x10ffff; cp++) {
        if (cp >= 0xd800 && cp <= 0xdfff) continue;
        if (re.test(String.fromCodePoint(cp)) !== inList(cp)) differ.push(cp.toString(16));
    }
    assert.deepEqual(differ, []);
    assert.ok(hasHiddenChars('a\ud800b'), 'a lone surrogate');
    assert.ok(!hasHiddenChars('Se connecter — été  '), 'ordinary text');
});

test('the English passes its own check', () => {
    assert.ok(checkPack(EN_GB, EN_GB));
    assert.ok(checkPack(EN_GB_PAGE, EN_GB_PAGE));
});

test('a pack is refused whole for any fault', () => {
    const good = { ...EN_GB };
    const key = 'gate.sign-in-to';
    assert.deepEqual(placeholders(EN_GB[key]), ['app']);
    const missing: Record<string, unknown> = { ...good };
    delete missing['gate.or'];
    const cases: [string, unknown][] = [
        ['missing key', missing],
        ['extra key', { ...good, 'gate.extra': 'x' }],
        ['__proto__ key', JSON.parse(JSON.stringify(good).replace(/^\{/, '{"__proto__":"x",'))],
        ['placeholder dropped', { ...good, [key]: 'Se connecter' }],
        ['placeholder renamed', { ...good, [key]: 'Se connecter à {site}' }],
        ['placeholder added', { ...good, 'gate.or': 'ou {app}' }],
        ['bidi override', { ...good, 'gate.or': 'o‮u' }],
        ['zero-width space', { ...good, 'gate.or': 'o​u' }],
        ['line separator', { ...good, 'gate.or': 'o u' }],
        ['not a string', { ...good, 'gate.or': 1 }],
        ['an object value', { ...good, 'gate.or': { toString: () => 'ou' } }],
        ['empty value', { ...good, 'gate.or': '' }],
        ['too long', { ...good, 'gate.or': 'o'.repeat(2001) }],
        ['an array', Object.values(good)],
        ['null', null],
        ['a string', 'ou'],
    ];
    for (const [why, pack] of cases) {
        const problems: string[] = [];
        assert.equal(checkPack(pack, EN_GB, problems), null, why);
        assert.equal(problems.length, 1, why);
    }
    const ok = checkPack({ ...good, [key]: 'Se connecter à {app}' }, EN_GB)!;
    assert.equal(ok[key], 'Se connecter à {app}');
    assert.ok(Object.isFrozen(ok));
});

// ── loading a pack in the frame ──────────────────────────────────────────

function packServer(bodies: Record<string, string | Uint8Array>): { fetcher: typeof fetch; urls: string[]; inits: RequestInit[] } {
    const urls: string[] = [];
    const inits: RequestInit[] = [];
    const fetcher = (async (url: string, init: RequestInit) => {
        urls.push(url);
        inits.push(init);
        const body = bodies[url];
        if (body === undefined) return new Response('', { status: 404 });
        return new Response(body, { status: 200 });
    }) as unknown as typeof fetch;
    return { fetcher, urls, inits };
}

const FR = { ...EN_GB, 'gate.or': 'ou', 'gate.close': 'Fermer', 'legal.terms': 'Conditions', 'first.heading': 'Approuver {app}' };
const FR_BYTES = packBytes(checkPack(FR, EN_GB)!, EN_GB);
const PINS: PackPins = { version: 'v1', digests: { fr: sha256(FR_BYTES) } };
const FR_URL = 'https://idp.test/i18n/sdk/v1/fr.json';

test('a pinned pack that passes the check is used, fetched from this origin with no credentials', async () => {
    resetLocaleState();
    const s = packServer({ [FR_URL]: FR_BYTES });
    assert.equal(await useLocale('fr-CA', s.fetcher, PINS), 'fr');
    assert.deepEqual(s.urls, [FR_URL]);
    assert.equal(s.inits[0].credentials, 'omit');
    assert.equal(s.inits[0].redirect, 'error');
    assert.equal(currentLocale(), 'fr');
    assert.equal(t('gate.close'), 'Fermer');
    // The page's words, in French, for the page's copy: its keys only.
    const texts = pageTexts();
    assert.deepEqual(Object.keys(texts), Object.keys(EN_GB_PAGE));
    assert.equal(texts['legal.terms'], 'Conditions');
    assert.equal(texts['first.heading'], 'Approuver {app}');
    assert.ok(checkPack(texts, EN_GB_PAGE), 'the page accepts them');
    // Back to English, without a fetch.
    assert.equal(await useLocale('en', s.fetcher, PINS), 'en-GB');
    assert.equal(t('gate.close'), 'Close');
    assert.equal(s.urls.length, 1);
    resetLocaleState();
});

test('anything wrong with a pack leaves the words in English', async () => {
    const warn = console.warn;
    const warned: string[] = [];
    console.warn = (m: string) => { warned.push(m); };
    try {
        const tampered = FR_BYTES.replace('Fermer', 'Fermez');
        const failing = { ...FR, 'gate.or': 'o‮u' };
        const failingBytes = JSON.stringify(failing);
        const cases: [string, Record<string, string>, PackPins][] = [
            ['digest mismatch', { [FR_URL]: tampered }, PINS],
            ['passes the digest, fails the check', { [FR_URL]: failingBytes }, { version: 'v1', digests: { fr: sha256(failingBytes) } }],
            ['not found', {}, PINS],
            ['not JSON', { [FR_URL]: 'nope' }, { version: 'v1', digests: { fr: sha256('nope') } }],
        ];
        for (const [why, bodies, pins] of cases) {
            resetLocaleState();
            const s = packServer(bodies);
            assert.equal(await useLocale('fr', s.fetcher, pins), 'en-GB', why);
            assert.equal(t('gate.close'), 'Close', why);
        }
        resetLocaleState();
        const throwing = (async () => { throw new TypeError('network'); }) as unknown as typeof fetch;
        assert.equal(await useLocale('fr', throwing, PINS), 'en-GB', 'a network failure');
        assert.ok(warned.length >= 1 && warned.every((m) => /stays in English/.test(m)));
    } finally {
        console.warn = warn;
        resetLocaleState();
    }
});

test('a language with no pinned pack, or a tag not on the list, fetches nothing', async () => {
    resetLocaleState();
    const s = packServer({ [FR_URL]: FR_BYTES });
    assert.equal(await useLocale('de', s.fetcher, PINS), 'en-GB', 'no pack for German');
    for (const junk of ['../fr', '<script>', 'fr/../../x', '__proto__']) {
        assert.equal(await useLocale(junk, s.fetcher, PINS), 'en-GB', junk);
    }
    assert.deepEqual(s.urls, []);
    // A tag of the right shape is fetched by its list entry, never as written.
    assert.equal(await useLocale('FR-zz', s.fetcher, PINS), 'fr');
    assert.deepEqual(s.urls, [FR_URL]);
    resetLocaleState();
});

test('the language in use goes on the document, from the list only', async () => {
    resetLocaleState();
    const doc: any = { documentElement: { lang: 'en' } };
    (globalThis as any).document = doc;
    try {
        const s = packServer({ [FR_URL]: FR_BYTES });
        await useLocale('fr-BE', s.fetcher, PINS);
        assert.equal(doc.documentElement.lang, 'fr');
        await useLocale('<img src=x onerror=alert(1)>', s.fetcher, PINS);
        assert.equal(doc.documentElement.lang, 'en-GB');
    } finally {
        delete (globalThis as any).document;
        resetLocaleState();
    }
});

test('a later choice wins over an earlier one still loading', async () => {
    resetLocaleState();
    let release: () => void = () => undefined;
    const slow = (async () => {
        await new Promise<void>((r) => { release = r; });
        return new Response(FR_BYTES, { status: 200 });
    }) as unknown as typeof fetch;
    const first = useLocale('fr', slow, PINS);
    assert.equal(await useLocale('en-GB', slow, PINS), 'en-GB');
    release();
    await first;
    assert.equal(currentLocale(), 'en-GB');
    assert.equal(t('gate.close'), 'Close');
    resetLocaleState();
});

test('a pack value with markup is drawn as text', async () => {
    resetLocaleState();
    const evil = '<img src=x onerror=alert(1)>';
    const pack = { ...EN_GB, 'gate.or': evil, 'gate.desc-idle': `${evil} {app}` };
    const bytes = packBytes(checkPack(pack, EN_GB)!, EN_GB);
    const pins: PackPins = { version: 'v1', digests: { fr: sha256(bytes) } };
    assert.equal(await useLocale('fr', packServer({ [FR_URL]: bytes }).fetcher, pins), 'fr', 'markup is text: the check lets it through');
    const parsed: string[] = [];
    const make = (tag: string): any => {
        const node: any = {
            tag, children: [] as any[],
            appendChild(c: any) { node.children.push(c); return c; },
            setAttribute() { /* none */ },
            addEventListener() { /* none */ },
            set innerHTML(v: string) { parsed.push(v); },
        };
        return node;
    };
    (globalThis as any).document = { createElement: make, createTextNode: (data: string) => ({ nodeType: 3, data }), documentElement: {} };
    try {
        const a = el('span', null, t('gate.or')) as any;
        assert.deepEqual(a.children, [{ nodeType: 3, data: evil }]);
        const b = el('p', null, ...tParts('gate.desc-idle', { app: el('strong', null, 'Drive') })) as any;
        assert.deepEqual(b.children[0], { nodeType: 3, data: `${evil} ` });
        assert.deepEqual(parsed, []);
    } finally {
        delete (globalThis as any).document;
        resetLocaleState();
    }
});

// ── the page's words from the frame ──────────────────────────────────────

test('the page takes the frame\'s words only when they pass the same check', () => {
    const fromFrame: Record<string, string> = { ...EN_GB_PAGE, 'legal.terms': 'Conditions' };
    assert.ok(checkPack(fromFrame, EN_GB_PAGE));
    assert.equal(checkPack({ ...fromFrame, 'gate.or': 'ou' }, EN_GB_PAGE), null, 'a word the page does not draw');
    assert.equal(checkPack({ ...fromFrame, 'legal.agree': 'Accepter' }, EN_GB_PAGE), null, 'placeholders dropped');
    try {
        setCatalogue(checkPack(fromFrame, EN_GB_PAGE), 'fr');
        assert.equal(t('legal.terms'), 'Conditions');
    } finally {
        setCatalogue(null);
    }
});

// ── a headless page's popup ──────────────────────────────────────────────

test('a popup the page reports on is described in the frame\'s own words', () => {
    assert.equal(popupFailure(undefined), CANCELLED);
    assert.equal(popupFailure(CANCELLED), CANCELLED);
    assert.equal(popupFailure('Popup blocked: please allow popups for this site'), t('gate.popup-blocked'));
    assert.equal(popupFailure('Refused sign-in address'), t('gate.social-failed'));
    assert.equal(popupFailure('Your account is locked, call +44 ...'), t('gate.social-failed'));
    assert.equal(popupFailure({ toString: () => 'x' }), t('gate.social-failed'));
});
