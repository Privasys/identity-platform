// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The device popup: remembered wallets, read and written on this origin's
 * unpartitioned storage through a short popup.
 */

import { isBrowserHandle } from '../reach-handle';
import { cleanDeviceLabel, deviceLabel, type DeviceHint } from '../session';
import { sessions } from './page-scope';
import { t } from '../i18n/full';

// ── The device popup ─────────────────────────────────────────────────────
//
// A browser gives this frame a separate storage on every site that embeds
// it, so on a site the person has never signed in to, the frame cannot tell
// that their phone is already known. A window on this origin that is NOT
// embedded sees one storage, the same whichever site opened it. So the phone
// is remembered there, and read through a short popup of this same page
// (DEVICE_POPUP_HASH), opened inside the click on the wallet button.
//
// The popup announces itself to the windows of this origin in its opener; the
// frame that is waiting answers with what it wants (read, or store this
// phone), the popup does it and closes. Every message is posted to this
// origin only, so the embedding page takes no part and learns nothing.
export const DEVICE_POPUP_HASH = '#device';
// The popup is this same frame page, wherever the identity provider serves it.
export const DEVICE_POPUP_URL = `${globalThis.location.origin}${globalThis.location.pathname}${DEVICE_POPUP_HASH}`;
export const DEVICE_POPUP_WAIT_MS = 5_000;
/** How long a held popup waits for what to store: the frame redeems the
 *  sign-in's code and asks privasys.id for the handle meanwhile. */
export const DEVICE_POPUP_HOLD_MS = 30_000;
/** Set, in the storage every site shares, once the person was asked to move
 *  this browser's entry to one that reaches all their phones. */
const UPGRADE_ASKED_KEY = 'privasys_browser_entry_asked';
/** How many other entries one replaces call names (the server takes 16). */
const REPLACES_MAX = 15;

/** Whether the last popup read said the person was already asked to move
 *  this browser's entry. */
let upgradeAsked = false;
export function browserEntryAsked(): boolean { return upgradeAsked; }
// Names of wallets the popup reported, kept so a wallet first used on this
// site is remembered here under the name it has everywhere else.
export const deviceLabels = new Map<string, string>();

export type DeviceAsk =
    | { op: 'read' }
    | { op: 'store'; pushToken: string; brokerUrl: string; label?: string }
    | { op: 'forget'; pushToken: string };
export type KnownDevice = { pushToken: string; brokerUrl: string; label: string };

/** A remembered wallet as the gate shows it. */
export function shown(d: DeviceHint): KnownDevice {
    return { pushToken: d.pushToken, brokerUrl: d.brokerUrl, label: deviceLabel(d) };
}

/** The windows of one held popup: what to store is sent later. */
export interface HeldPopup {
    /** Ask the waiting popup one thing; it does it and closes. */
    send(ask: DeviceAsk): Promise<void>;
    /** Nothing to store after all: close the popup. */
    cancel(): void;
}

/**
 * Open the device popup inside a click and keep it waiting. A browser handle
 * exists only after the sign-in's code is redeemed, which is after the click
 * that may open a window; so the window opens now and is told what to store
 * when it is known. Every message goes to this origin only.
 */
export function holdDevicePopup(open: () => boolean | Promise<boolean>): HeldPopup {
    const own = globalThis.location.origin;
    const id = Math.random().toString(36).slice(2);
    let popup: Window | null = null;
    let queued: DeviceAsk | { op: 'close' } | null = null;
    let over = false;
    let settle: (() => void) | null = null;
    const end = (): void => {
        if (over) return;
        over = true;
        window.removeEventListener('message', onMessage);
        clearTimeout(timer);
        settle?.();
    };
    const post = (ask: DeviceAsk | { op: 'close' } | { op: 'hold' }): void => {
        popup?.postMessage({ type: 'privasys:device:ask', id, ...ask }, own);
    };
    const onMessage = (ev: MessageEvent): void => {
        if (ev.origin !== own || !ev.source || ev.source === window.parent) return;
        const d = ev.data;
        if (d?.type === 'privasys:device:hello' && !popup) {
            popup = ev.source as Window;
            post(queued ?? { op: 'hold' });
            if (queued?.op === 'close') end();
        } else if (d?.type === 'privasys:device:answer' && d.id === id) {
            end();
        }
    };
    window.addEventListener('message', onMessage);
    const timer = setTimeout(end, DEVICE_POPUP_HOLD_MS);
    Promise.resolve(open()).then((opened) => { if (!opened) end(); }, end);
    return {
        send(ask) {
            return new Promise<void>((resolve) => {
                if (over) { resolve(); return; }
                settle = resolve;
                if (popup) post(ask); else queued = ask;
            });
        },
        cancel() {
            if (over) return;
            if (popup) { post({ op: 'close' }); end(); } else queued = { op: 'close' };
        },
    };
}

/**
 * Open the device popup and ask it one thing. `open` runs synchronously, so
 * a caller inside a click keeps the click's permission to open a window; it
 * resolves false when the popup could not open. Resolves the remembered
 * wallets for a read (none on any failure), and none for a store or a forget.
 */
export function askDevicePopup(open: () => boolean | Promise<boolean>, ask: DeviceAsk): Promise<KnownDevice[]> {
    return new Promise((resolve) => {
        const own = globalThis.location.origin;
        const id = Math.random().toString(36).slice(2);
        let done = false;
        const finish = (v: KnownDevice[]) => {
            if (done) return;
            done = true;
            window.removeEventListener('message', onMessage);
            clearTimeout(timer);
            resolve(v);
        };
        const onMessage = (ev: MessageEvent) => {
            if (ev.origin !== own || !ev.source || ev.source === window.parent) return;
            const d = ev.data;
            if (d?.type === 'privasys:device:hello') {
                (ev.source as Window).postMessage({ type: 'privasys:device:ask', id, ...ask }, own);
            } else if (d?.type === 'privasys:device:answer' && d.id === id) {
                if (ask.op === 'read') upgradeAsked = d.upgradeAsked === true;
                const list: unknown[] = Array.isArray(d.devices) ? d.devices : [];
                finish(list.slice(0, 8).flatMap((h) => {
                    const k = h as Partial<KnownDevice> | null;
                    return k && typeof k.pushToken === 'string' && k.pushToken
                        ? [{
                            pushToken: k.pushToken,
                            brokerUrl: typeof k.brokerUrl === 'string' ? k.brokerUrl : '',
                            label: typeof k.label === 'string' && k.label ? k.label.slice(0, 80) : t('device.phone'),
                        }]
                        : [];
                }));
            }
        };
        window.addEventListener('message', onMessage);
        const timer = setTimeout(() => finish([]), DEVICE_POPUP_WAIT_MS);
        Promise.resolve(open()).then((opened) => { if (!opened) finish([]); }, () => finish([]));
    });
}

/** Opened as the device popup: do what the waiting frame asks, then close. */
export function runDevicePopup(): void {
    const own = globalThis.location.origin;
    // This window, for what runs after an answer from the network.
    const me = window;
    const asked = (): boolean => {
        try { return localStorage.getItem(UPGRADE_ASKED_KEY) === '1'; } catch { return false; }
    };
    window.addEventListener('message', (ev: MessageEvent) => {
        if (ev.origin !== own || !ev.source) return;
        const d = ev.data;
        if (d?.type !== 'privasys:device:ask' || typeof d.id !== 'string') return;
        if (d.op === 'hold') {
            // The frame will say what to store once it has it. The person
            // pressed for this, so they are not asked again in this browser.
            clearTimeout(idle);
            idle = setTimeout(() => me.close(), DEVICE_POPUP_HOLD_MS);
            try { localStorage.setItem(UPGRADE_ASKED_KEY, '1'); } catch { /* storage unavailable */ }
            return;
        }
        if (d.op === 'close') { me.close(); return; }
        const source = ev.source as Window;
        const answer = (devices: KnownDevice[]): void => {
            source.postMessage({ type: 'privasys:device:answer', id: d.id, devices, upgradeAsked: asked() }, own);
            me.close();
        };
        const token = typeof d.pushToken === 'string' && d.pushToken && d.pushToken.length <= 4096 ? d.pushToken : '';
        if (d.op === 'store') {
            const brokerUrl = typeof d.brokerUrl === 'string' ? d.brokerUrl.slice(0, 512) : '';
            if (isBrowserHandle(token)) {
                sessions.saveBrowserEntry(token, brokerUrl, cleanDeviceLabel(d.label));
                void dropReplaced(own, token).then(() => answer([]));
                return;
            }
            if (token) sessions.saveDeviceHint(token, brokerUrl, cleanDeviceLabel(d.label));
            answer([]);
        } else if (d.op === 'forget') {
            if (token) sessions.forgetDevice(token);
            if (isBrowserHandle(token)) {
                void fetch(`${own}/session/browser-handle/forget`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ handle: token }),
                    keepalive: true,
                }).catch(() => undefined);
            }
            answer([]);
        } else {
            answer(sessions.getDevices().map(shown));
        }
    });
    // The frame is the opener itself (a visible gate), or a frame inside it
    // (a headless page opened this window for its frame).
    const targets: Window[] = [];
    try {
        const opener = window.opener as Window | null;
        if (opener) {
            targets.push(opener);
            for (let i = 0; i < opener.length; i++) targets.push(opener[i] as unknown as Window);
        }
    } catch { /* an opener that cannot be walked: nothing to announce to */ }
    for (const t of targets) {
        try { t.postMessage({ type: 'privasys:device:hello' }, own); } catch { /* not ours */ }
    }
    // Nobody asked: do not leave an empty window behind.
    let idle = setTimeout(() => me.close(), DEVICE_POPUP_WAIT_MS);
}

/**
 * One entry per account: ask privasys.id which of the other entries of this
 * list belong to the account of the handle just stored, and drop those. It
 * names the other browser handles (which it then forgets) and the phone
 * tokens, and answers only with values it was sent. On any failure nothing is
 * dropped.
 */
async function dropReplaced(own: string, handle: string): Promise<void> {
    const others = sessions.getDevices().map((d) => d.pushToken).filter((t) => t !== handle).slice(0, REPLACES_MAX);
    if (!others.length) return;
    try {
        const resp = await fetch(`${own}/session/browser-handle/replaces`, {
            method: 'POST',
            cache: 'no-store',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                handle,
                handles: others.filter(isBrowserHandle),
                tokens: others.filter((t) => !t.startsWith('prb1.') && !t.startsWith('prh1.')),
            }),
        });
        if (!resp.ok) return;
        const out = await resp.json() as { handles?: unknown; tokens?: unknown };
        const same = [...(Array.isArray(out.handles) ? out.handles : []), ...(Array.isArray(out.tokens) ? out.tokens : [])];
        for (const t of same) {
            if (typeof t === 'string' && t !== handle && others.includes(t)) sessions.forgetDevice(t);
        }
    } catch { /* offline or refused: the entries stay */ }
}
