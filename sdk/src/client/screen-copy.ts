// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The words of the SDK's own screens, one set per situation. `{app}` is the
 * app's name. A page rewords or translates any of them with
 * {@link AuthFrameConfig.screenTexts}, keyed `<screen>.<part>`, for example
 * `new-version.heading`. Plain text only: every value is set as text.
 */

import { fill, lookup } from '../i18n/page';

/** The art a screen shows (an own key of the illustration table). */
export type ScreenArt =
    | 'new-version' | 'platform' | 'phone' | 'secure-channel' | 'files-locked'
    | 'not-approved' | 'wait' | 'session' | 'update' | 'share-more';

export interface ScreenCopy {
    /** Which screen (its key in the table), for a headless page. */
    id: string;
    art: ScreenArt;
    /** Left panel (laptops): why this screen is shown. */
    title: string;
    description: string;
    bullets: string[];
    /** Right panel: the request line, a whole sentence with the app's name
     *  in it ("My App asks for your approval"). */
    requestLine: string;
    /** The request line as it was before it became a whole sentence: the
     *  words after the app's name ("asks for your approval"), for headless
     *  pages that put the name first themselves. In a language that puts the
     *  name elsewhere, this is the whole sentence. */
    request: string;
    /** The request line with `{app}` kept, for drawing the name in bold; a
     *  page's own words without `{app}` come after the name, as before. */
    requestTemplate: string;
    heading: string;
    text: string;
}

/** Each screen's art. Its words are the catalogue's `<screen>.<part>` keys. */
const ART: Record<string, ScreenArt> = {
    'new-version': 'new-version',
    platform: 'platform',
    expired: 'new-version',
    invalid: 'new-version',
    first: 'secure-channel',
    spend: 'phone',
    waiting: 'phone',
    'not-approved': 'not-approved',
    unreachable: 'not-approved',
    restoring: 'secure-channel',
    busy: 'wait',
    'not-responding': 'wait',
    'signed-out': 'session',
    'signed-in-again': 'session',
    'update-needed': 'update',
    'no-credits': 'share-more',
    'signin-unavailable': 'wait',
};

/** Every screen, by id. */
export const SCREEN_IDS: readonly string[] = Object.keys(ART);

/** The parts of a screen that are words (bullets are `bullet1` to `bullet5`). */
export const SCREEN_PARTS = ['title', 'description', 'request', 'heading', 'text'] as const;

/** The most bullets a screen shows. */
export const SCREEN_BULLETS = 5;

export type Texts = Partial<Record<string, string>> | undefined;

/** The words of one screen, with the page's overrides. */
export function screenCopy(id: string, app: string, texts?: Texts, extra?: Record<string, string>): ScreenCopy {
    const known = Object.prototype.hasOwnProperty.call(ART, id);
    const sid = known ? id : 'first';
    const vars = { ...extra, app };
    // The page's words for a part of this screen, else the catalogue's.
    const part = (p: string): string | undefined => texts?.[`${id}.${p}`] ?? lookup(`${sid}.${p}`);
    const bullets = Array.from({ length: SCREEN_BULLETS }, (_, i) => part(`bullet${i + 1}`)).filter((b): b is string => !!b);
    return {
        id: sid,
        art: ART[sid],
        title: fill(part('title') ?? '', vars),
        description: fill(part('description') ?? '', vars),
        bullets: bullets.map((b) => fill(b, vars)),
        ...requestCopy(part('request') ?? '', app, extra),
        heading: fill(part('heading') ?? '', vars),
        text: fill(part('text') ?? '', vars),
    };
}

const APP = '{app}';

/** The request line's forms (see {@link ScreenCopy}). The `{app}` in a value
 *  is kept for last, so a value put in for another placeholder cannot add one. */
function requestCopy(raw: string, app: string, extra?: Record<string, string>): Pick<ScreenCopy, 'requestLine' | 'request' | 'requestTemplate'> {
    const others = { ...extra };
    delete others.app;
    const parts = raw.split(APP).map((p) => fill(p, others));
    const requestTemplate = parts.join(APP);
    if (parts.length === 1) {
        // A page's own words from before: they follow the app's name.
        return { requestTemplate, request: requestTemplate, requestLine: requestTemplate ? `${app} ${requestTemplate}` : app };
    }
    const requestLine = parts.join(app);
    const request = parts.length === 2 && parts[0] === '' ? parts[1].replace(/^ /, '') : requestLine;
    return { requestTemplate, request, requestLine };
}

/** The request line as text and the app's name as `name`, a node. */
export function requestNodes(template: string, name: Node): (Node | string)[] {
    const parts = template.split(APP);
    if (parts.length === 1) return template ? [name, ` ${template}`] : [name];
    const out: (Node | string)[] = [];
    parts.forEach((p, i) => {
        if (i > 0) out.push(i === 1 ? name : name.cloneNode(true));
        if (p) out.push(p);
    });
    return out;
}

/** A button's, link's or banner's words. */
export function word(key: string, app: string, texts?: Texts): string {
    return fill(texts?.[key] ?? lookup(key) ?? key, { app });
}

/** The screen that explains why a channel needs the wallet again. */
export function approvalScreen(reason: string | null): string {
    switch (reason) {
        case 'workload-changed': return 'new-version';
        case 'enc-changed': return 'platform';
        case 'voucher-expired': return 'expired';
        case 'voucher-invalid':
        case 'rejected':
            return 'invalid';
        case 'spend-consent-required': return 'spend';
        default: return 'first';
    }
}

/** A countdown as m:ss. */
export function clock(ms: number): string {
    const s = Math.max(0, Math.ceil(ms / 1000));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
