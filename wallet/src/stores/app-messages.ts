// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * App messages still waiting on the holder: a request or an invitation an
 * attested app sent. The IdP keeps each for a few days, sealed to the holder's
 * key, so one whose push was swiped away or never came is still on Access.
 *
 * Opening one follows its link, which only ever points at the host the
 * platform verified for the app (services/app-message), and tells the IdP to
 * forget it. Not persisted: it is refilled from the IdP each time.
 */

import { create } from 'zustand';

import { APP_FORM_TYPE, checkForm, type AppForm } from '@/services/app-form';
import { APPROVAL_TYPE, readApprovalPayload, type Approval } from '@/services/approval';
import { appMessageLink, readAppMessage, APP_MESSAGE_TYPE, type AppMessageContent } from '@/services/app-message';
import { isDemo } from '@/services/demo/gate';
import { openSealedNotification } from '@/services/notify-seal';
import { oneLoadAtATime } from '@/services/idp-list';
import { callWithPlatformToken, hasPlatformIdentity } from '@/services/platform-token';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

export interface WaitingAppMessage extends AppMessageContent {
    id: string;
    /** 'app-message', 'app-form' for a question answered in the wallet, or
     *  'approval' for an act the holder approves. */
    type: string;
    appId?: string;
    appName?: string;
    appHost?: string;
    /** For a form: the app's short name and its platform hostname (built
     *  from that name), where the form is confirmed and answered. */
    appSlug?: string;
    platformHost?: string;
    /** Where opening it goes, or undefined when it carries no usable link. */
    link?: string;
    /** For an app-form: the form, only when it parsed and its digest is the
     *  one the IdP recorded. A form this phone cannot show has none. */
    form?: AppForm;
    /** For an approval: the approval, only when it parsed and its digest is
     *  the one the IdP recorded. */
    approval?: Approval;
    createdAt: number;
    /** When it stops waiting (seconds); an approval waits minutes. */
    expiresAt?: number;
    /** The digest privasys.id recorded for a listed form or approval. */
    recordedDigest?: string;
}

export interface ListedMessage {
    id?: unknown;
    type?: unknown;
    kind?: unknown;
    app_id?: unknown;
    app_name?: unknown;
    app_host?: unknown;
    app_slug?: unknown;
    app_platform_host?: unknown;
    form_digest?: unknown;
    sealed?: unknown;
    /** The copy sealed to this phone's X-Wing push key, bound to the id. */
    sealed_v2?: unknown;
    created_at?: unknown;
    expires_at?: unknown;
}

/** One listed or pushed message, as the wallet shows it. */
export async function readMessage(r: ListedMessage): Promise<WaitingAppMessage | null> {
    if (typeof r?.id !== 'string' || !r.id) return null;
    const type = r.type === APP_FORM_TYPE ? APP_FORM_TYPE : r.type === APPROVAL_TYPE ? APPROVAL_TYPE : APP_MESSAGE_TYPE;
    const kindHint = typeof r.kind === 'string' ? r.kind : undefined;
    // Sealed with the type as associated data, so a message cannot be
    // replayed as a form or the other way round.
    // This phone's own X-Wing copy when there is one (services/push-key),
    // bound to the message id; otherwise the X25519 copy.
    const payload =
        typeof r.sealed_v2 === 'string' && r.sealed_v2
            ? // eslint-disable-next-line @typescript-eslint/no-require-imports
              await (require('@/services/push-key') as typeof import('@/services/push-key')).openPushPayload(r.sealed_v2, type, r.id)
            : typeof r.sealed === 'string' && r.sealed
              ? await openSealedNotification(r.sealed, type)
              : null;
    const appHost = typeof r.app_host === 'string' ? r.app_host : undefined;
    const base = {
        id: r.id,
        type,
        appId: typeof r.app_id === 'string' ? r.app_id : undefined,
        appName: typeof r.app_name === 'string' ? r.app_name : undefined,
        appHost,
        appSlug: typeof r.app_slug === 'string' ? r.app_slug : undefined,
        platformHost: typeof r.app_platform_host === 'string' ? r.app_platform_host : undefined,
        createdAt: typeof r.created_at === 'number' ? r.created_at : 0,
        expiresAt: typeof r.expires_at === 'number' ? r.expires_at : undefined,
        recordedDigest: typeof r.form_digest === 'string' ? r.form_digest : undefined,
    };
    // Why one cannot be shown, in fixed words: never the app's text.
    const unshown = (why: string) =>
        console.warn(
            `[APP-MESSAGE] ${type} ${r.id} cannot be shown: ${why}` +
                ` (copies: ${r.sealed_v2 ? 'push key' : 'no push key'}, ${r.sealed ? 'identity key' : 'no identity key'})`,
        );
    if (type === APPROVAL_TYPE) {
        const parsed = readApprovalPayload(payload);
        // As for a form: shown only when it is what the IdP will bind.
        const approval = parsed && (r.form_digest === undefined || r.form_digest === parsed.digest) ? parsed : undefined;
        if (!approval) unshown(!payload ? 'nothing this phone could open' : !parsed ? 'not an approval' : 'digest differs');
        return { ...base, kind: 'request', presented: [], approval };
    }
    if (type === APP_FORM_TYPE) {
        const checked = payload ? checkForm(payload.form) : 'nothing this phone could open';
        const parsed = typeof checked === 'string' ? undefined : checked;
        // What the holder sees must be what the IdP will bind their answer
        // to: a form whose digest differs from the recorded one is not shown.
        const form = parsed && (r.form_digest === undefined || r.form_digest === parsed.digest) ? parsed : undefined;
        if (!form) unshown(typeof checked === 'string' ? checked : 'digest differs');
        return {
            ...base,
            kind: kindHint === 'invitation' ? 'invitation' : 'request',
            presented: [],
            form,
            link: form ? appMessageLink(appHost, form.link) : undefined,
        };
    }
    const content = readAppMessage(payload, kindHint);
    return { ...base, ...content, link: appMessageLink(appHost, content.path) };
}

/** Turn the IdP's list into what Access shows. Malformed and expired rows are
 *  dropped; a payload this phone cannot open still lists the app and kind. */
export async function readListed(body: unknown, nowSeconds: number): Promise<WaitingAppMessage[]> {
    const rows = (body as { messages?: unknown })?.messages;
    if (!Array.isArray(rows)) return [];
    const out: WaitingAppMessage[] = [];
    for (const r of rows as ListedMessage[]) {
        if (typeof r?.expires_at !== 'number' || r.expires_at <= nowSeconds) continue;
        const m = await readMessage(r);
        if (m) out.push(m);
    }
    return out;
}

interface AppMessagesState {
    messages: WaitingAppMessage[];
    /** The last load could not read the list: what is shown may be missing
     *  something. Never set for a wallet with no privasys.id identity. */
    loadFailed: boolean;
    /** Ask the IdP what is waiting. Never prompts unless `interactive` (the
     *  holder tapped Try again), which may mint a token with Face ID. */
    refresh: (opts?: { interactive?: boolean }) => Promise<void>;
    /** The holder opened or dismissed it: drop it here and at the IdP. */
    dismiss: (id: string) => Promise<void>;
    /** Follow its link, if any, then dismiss it. */
    open: (message: WaitingAppMessage) => Promise<void>;
    /** Add one that arrived by push, so its screen can open before the list
     *  is refreshed. Replaces a listed copy with the same id. */
    remember: (message: WaitingAppMessage) => void;
    /** Drop one from this phone's list only (a form once answered: the IdP
     *  already took it). */
    forget: (id: string) => void;
    clearAll: () => void;
}

/**
 * Ask the IdP what is waiting. A token privasys.id refuses is dropped
 * (platform-token); in the background nothing is minted, so the list says it
 * could not load and the holder's Try again mints one.
 */
/** ?device_tag= for this phone on the main account, so privasys.id hands
 *  over the copies sealed to this phone's push key; empty without one. */
async function listQuery(): Promise<string> {
    try {
        // Loaded when listing, so this store stays importable without them.
        /* eslint-disable @typescript-eslint/no-require-imports */
        const { getPrivasysAccount } = require('@/services/privasys-id') as typeof import('@/services/privasys-id');
        const { mainAccountUserId, myDeviceTag } = require('@/services/devices') as typeof import('@/services/devices');
        /* eslint-enable @typescript-eslint/no-require-imports */
        const account = getPrivasysAccount();
        if (!account?.userId) {
            console.warn('[APP-MESSAGE] listing without a device tag: no privasys.id account on this phone');
            return '';
        }
        return `?device_tag=${encodeURIComponent(await myDeviceTag(mainAccountUserId(account.userId)))}`;
    } catch (e) {
        console.warn('[APP-MESSAGE] listing without a device tag:', e instanceof Error ? e.message : String(e));
        return '';
    }
}

/** Whether a form or an approval carries what its screen shows. */
function readable(m: WaitingAppMessage): boolean {
    return m.type === APP_FORM_TYPE ? !!m.form : m.type === APPROVAL_TYPE ? !!m.approval : true;
}

/**
 * The list as read, except that a form or an approval this phone already
 * opened (from its push) is not replaced by a listed copy it cannot open: the
 * screen showing it would otherwise go blank. Kept only when it is the same
 * message as listed: same id and type, and the digest privasys.id recorded
 * for it, which a push does not carry.
 */
export function keepReadable(listed: WaitingAppMessage[], held: WaitingAppMessage[]): WaitingAppMessage[] {
    return listed.map((m) => {
        if (readable(m) || !m.recordedDigest) return m;
        const mine = held.find(
            (h) => h.id === m.id && h.type === m.type && readable(h) && (h.form?.digest ?? h.approval?.digest) === m.recordedDigest,
        );
        return mine ? { ...mine, recordedDigest: m.recordedDigest, expiresAt: m.expiresAt ?? mine.expiresAt } : m;
    });
}

const loadList = oneLoadAtATime(async (interactive) => {
    const set = useAppMessagesStore.setState;
    try {
        const query = await listQuery();
        const called = await callWithPlatformToken(
            (token) => fetch(`${IDP_BASE}/wallet/app-messages${query}`, { headers: { Authorization: `Bearer ${token}` } }),
            { interactive },
        );
        if (!called) {
            set({ loadFailed: hasPlatformIdentity() });
            return;
        }
        const { res } = called;
        if (!res.ok) {
            console.warn(`[APP-MESSAGE] could not list waiting messages (${res.status})`);
            set({ loadFailed: true });
            return;
        }
        await loadSettled();
        const listed = await readListed(await res.json(), Math.floor(Date.now() / 1000));
        const held = useAppMessagesStore.getState().messages;
        set({ messages: keepReadable(listed, held).filter((m) => !isSettled(m.id)), loadFailed: false });
    } catch (e) {
        console.warn('[APP-MESSAGE] could not list waiting messages', e);
        set({ loadFailed: true });
    }
});

// Messages the holder answered or dismissed on this phone, for as long as
// privasys.id could have listed them (72 hours): a push replayed within that
// time, carrying the same message id, does not show one again. Kept on the
// phone across restarts.
const SETTLED_KEY = 'app-messages-settled.v1';
const SETTLED_FOR_MS = 72 * 60 * 60 * 1000;
const settled = new Map<string, number>();
let settledLoaded: Promise<void> | null = null;

function storage(): typeof import('@/utils/storage') | null {
    try {
        // Loaded here: this store is imported where react-native is not.
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        return require('@/utils/storage') as typeof import('@/utils/storage');
    } catch {
        return null;
    }
}

/** Read the settled ids kept on the phone, once. */
export function loadSettled(): Promise<void> {
    settledLoaded ??= (async () => {
        try {
            const raw = await storage()?.getItemAsync(SETTLED_KEY);
            const now = Date.now();
            for (const [id, until] of Object.entries(raw ? (JSON.parse(raw) as Record<string, number>) : {})) {
                if (until > now && !settled.has(id)) settled.set(id, until);
            }
        } catch {
            /* none kept */
        }
    })();
    return settledLoaded;
}

function settle(id: string): void {
    const now = Date.now();
    settled.set(id, now + SETTLED_FOR_MS);
    for (const [k, until] of settled) if (until <= now) settled.delete(k);
    void storage()
        ?.setItemAsync(SETTLED_KEY, JSON.stringify(Object.fromEntries(settled)))
        .catch(() => undefined);
}

/** Whether the holder already answered or dismissed this message here. */
export function isSettled(id: string): boolean {
    const until = settled.get(id);
    return until !== undefined && until > Date.now();
}

export async function dismissAppMessage(id: string): Promise<void> {
    settle(id);
    try {
        await callWithPlatformToken(
            (token) =>
                fetch(`${IDP_BASE}/wallet/app-messages/${encodeURIComponent(id)}`, {
                    method: 'DELETE',
                    headers: { Authorization: `Bearer ${token}` },
                }),
            { interactive: false },
        );
    } catch {
        // It expires at the IdP within days anyway.
    }
}

export const useAppMessagesStore = create<AppMessagesState>((set, get) => ({
    messages: [],

    loadFailed: false,

    refresh: (opts) => {
        // The demo's waiting items are seeded; there is no IdP to ask.
        if (isDemo()) return Promise.resolve();
        return loadList(opts);
    },

    dismiss: async (id) => {
        settle(id);
        set({ messages: get().messages.filter((m) => m.id !== id) });
        await dismissAppMessage(id);
    },

    open: async (message) => {
        if (message.link) {
            try {
                // Loaded here, not at the top: this store is imported by the
                // wipe, which runs where react-native is not loaded.
                const { Linking } = await import('react-native');
                await Linking.openURL(message.link);
            } catch (e) {
                console.warn('[APP-MESSAGE] could not open the link', e);
                return;
            }
        }
        await get().dismiss(message.id);
    },

    remember: (message) => {
        // A replayed push of a message already answered or dismissed here.
        if (isSettled(message.id)) return;
        set({ messages: [message, ...get().messages.filter((m) => m.id !== message.id)] });
    },

    forget: (id) => {
        settle(id);
        set({ messages: get().messages.filter((m) => m.id !== id) });
    },

    clearAll: () => set({ messages: [], loadFailed: false }),
}));
