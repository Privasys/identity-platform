// The SDK's words live in one catalogue (src/i18n/en-GB.json): every key the
// code names exists, every key is used, placeholders match their calls, and a
// value is only ever text, never markup. Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

import { EN_GB, fill, lookup, setCatalogue, t, tParts } from '../src/i18n/full';
import { SCREEN_BULLETS, SCREEN_IDS, SCREEN_PARTS, screenCopy, word } from '../src/client/screen-copy';
import { RECONNECT_TEXTS, reasonText } from '../src/client/reconnect-prompt';
import { el } from '../src/ui/dom';

function sources(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) return sources(p);
        return p.endsWith('.ts') ? [p] : [];
    });
}

const files = sources('src').map((p) => ({ p: p.replace(/\\/g, '/'), s: readFileSync(p, 'utf8') }));
const code = files.filter((f) => !f.p.includes('src/i18n/'));
const keys = Object.keys(EN_GB);
const PREFIXED = /'((?:gate|legal|device|approvals|usage|reconnect-prompt)\.[a-z0-9-]+)'/g;
const placeholders = (s: string): string[] => [...s.matchAll(/\{([a-z][a-z0-9-]*)\}/g)].map((m) => m[1]).sort();

/** The keys the code names: prefixed literals, the screens' words, and the
 *  reconnect card's texts. */
function usedKeys(): Set<string> {
    const used = new Set<string>();
    for (const { s } of code) for (const m of s.matchAll(PREFIXED)) used.add(m[1]);
    // A button's word may be chosen by a condition inside w(...): any literal
    // of the key in the client counts.
    const client = code.filter((f) => f.p.startsWith('src/client/') && !f.p.endsWith('screen-copy.ts')).map((f) => f.s).join('\n');
    for (const k of keys.filter((x) => !x.includes('.'))) if (client.includes(`'${k}'`)) used.add(k);
    for (const id of SCREEN_IDS) {
        for (const part of SCREEN_PARTS) used.add(`${id}.${part}`);
        for (let i = 1; i <= SCREEN_BULLETS; i++) used.add(`${id}.bullet${i}`);
    }
    for (const k of RECONNECT_TEXTS) used.add(`reconnect-prompt.${k}`);
    return used;
}

test('every key the code names is in the catalogue', () => {
    const missing: string[] = [];
    for (const { p, s } of code) {
        for (const m of s.matchAll(PREFIXED)) if (lookup(m[1]) === undefined) missing.push(`${p}: ${m[1]}`);
        if (!p.startsWith('src/client/')) continue;
        for (const m of s.matchAll(/\b(?:w|word)\(\s*'([a-z0-9-]+)'/g)) if (lookup(m[1]) === undefined) missing.push(`${p}: ${m[1]}`);
    }
    for (const id of SCREEN_IDS) {
        for (const part of ['title', 'description', 'request', 'heading', 'text', 'bullet1']) {
            if (lookup(`${id}.${part}`) === undefined) missing.push(`screen ${id}.${part}`);
        }
    }
    for (const k of RECONNECT_TEXTS) if (lookup(`reconnect-prompt.${k}`) === undefined) missing.push(`reconnect-prompt.${k}`);
    assert.deepEqual(missing, []);
});

test('every key in the catalogue is used', () => {
    const used = usedKeys();
    assert.deepEqual(keys.filter((k) => !used.has(k)), []);
    assert.ok(keys.length > 200, 'the catalogue holds the gate and the screens');
});

test('every call fills exactly the placeholders its value has', () => {
    let calls = 0;
    for (const { p, s } of code) {
        // t('key', { name: ..., other }): plain-text values.
        for (const m of s.matchAll(/\bt\(\s*'([a-z0-9.-]+)'\s*(?:,\s*\{([^}]*)\})?\s*\)/g)) {
            calls++;
            const given = (m[2] ?? '').split(',').map((x) => x.split(':')[0].trim()).filter(Boolean).sort();
            assert.deepEqual(given, placeholders(lookup(m[1]) ?? ''), `${p}: t('${m[1]}')`);
        }
        // tParts(... 'key' ..., { name: el(...) }): nodes in a sentence.
        for (const m of s.matchAll(/\btParts\(([^{]*)\{([\s\S]*?)\}\)/g)) {
            const given = [...m[2].matchAll(/(\w+):\s*(?:el|t)\(/g)].map((x) => x[1]).sort();
            const named = [...m[1].matchAll(/'([a-z0-9.-]+)'/g)].map((x) => x[1]);
            assert.ok(named.length, `${p}: tParts names its key`);
            for (const k of named) { calls++; assert.deepEqual(given, placeholders(lookup(k) ?? ''), `${p}: tParts('${k}')`); }
        }
    }
    assert.ok(calls > 80, `the scan found the calls (${calls})`);
    // The screens fill {app} and a countdown's {time}; nothing else.
    for (const id of SCREEN_IDS) {
        for (const k of keys.filter((x) => x.startsWith(`${id}.`))) {
            for (const name of placeholders(EN_GB[k])) assert.ok(name === 'app' || name === 'time', `${k}: {${name}}`);
        }
    }
    // Words with no group fill {app}; the seal alone puts its brand in.
    for (const k of keys.filter((x) => !x.includes('.'))) {
        for (const name of placeholders(EN_GB[k])) assert.ok(name === 'app' || (k === 'secured-by' && name === 'brand'), `${k}: {${name}}`);
    }
    // Every request line is a whole sentence that names the app.
    for (const id of SCREEN_IDS) assert.ok(EN_GB[`${id}.request`].includes('{app}'), `${id}.request names the app`);
    // No em or en dashes in the English.
    for (const k of keys) assert.ok(!/[\u2013\u2014]/.test(EN_GB[k]), `${k}: a dash`);
});

test('the English words are the ones the code had', () => {
    assert.equal(t('gate.trust-question'), 'Trust this device?');
    assert.equal(t('gate.sign-in-to', { app: 'Drive' }), 'Sign in to Drive');
    assert.equal(t('gate.desc-push'), 'Check your phone and tap the notification from Privasys Wallet to approve this sign-in.');
    assert.equal(screenCopy('new-version', 'Drive').title, 'Drive has a new version');
    assert.equal(screenCopy('restoring', 'Drive').text, '');
    assert.equal(word('secured-by', 'X'), 'Secured by {brand}');
    assert.equal(reasonText(null, 'Drive'), 'The secure connection to Drive needs your approval again. Your phone may ask you to approve it.');
    assert.equal(reasonText({ needs: 'approval', reason: 'constructor' } as never, 'Drive'), reasonText(null, 'Drive'));
});

test('a placeholder is filled once: a value put in is never read again', () => {
    assert.equal(fill('{app} and {reason}', { app: '{reason}', reason: 'x' }), '{reason} and x');
    assert.equal(fill('{app}', { app: '$& $1' }), '$& $1');
    assert.equal(fill('{constructor}', {}), '{constructor}');
    assert.equal(t('no.such.key'), 'no.such.key');
});

// A document that records how el() builds: text nodes, and whether markup
// was ever parsed.
function fakeDocument(): { parsed: string[] } {
    const parsed: string[] = [];
    const make = (tag: string): any => {
        const node: any = {
            tag, children: [] as any[], attrs: {} as Record<string, string>,
            appendChild(c: any) { node.children.push(c); return c; },
            setAttribute(k: string, v: string) { node.attrs[k] = v; },
            addEventListener() { /* none */ },
            set innerHTML(v: string) { parsed.push(v); },
        };
        return node;
    };
    (globalThis as any).document = {
        createElement: make,
        createTextNode: (data: string) => ({ nodeType: 3, data }),
    };
    return { parsed };
}

test('a value with markup is shown as text, never parsed', () => {
    const doc = fakeDocument();
    const evil = '<img src=x onerror=alert(1)>';
    try {
        setCatalogue({ 'gate.or': evil, 'gate.desc-idle': `${evil} {app}`, 'gate.sign-in-to': `${evil} {app}` });
        const a = el('span', null, t('gate.or')) as any;
        assert.deepEqual(a.children, [{ nodeType: 3, data: evil }]);
        const b = el('p', null, ...tParts('gate.desc-idle', { app: el('strong', null, 'Drive') })) as any;
        assert.deepEqual(b.children[0], { nodeType: 3, data: `${evil} ` });
        assert.equal(b.children[1].tag, 'strong');
        const c = el('h2', null, t('gate.sign-in-to', { app: evil })) as any;
        assert.deepEqual(c.children, [{ nodeType: 3, data: `${evil} ${evil}` }]);
        assert.deepEqual(doc.parsed, [], 'nothing was set as markup');
    } finally {
        setCatalogue(null);
        delete (globalThis as any).document;
    }
    assert.equal(t('gate.or'), 'or', 'the built-in catalogue is back');
});

test('a key the active catalogue lacks still reads in English', () => {
    try {
        setCatalogue({ 'gate.or': 'ou' });
        assert.equal(t('gate.or'), 'ou');
        assert.equal(t('gate.back'), 'Back');
    } finally {
        setCatalogue(null);
    }
});
