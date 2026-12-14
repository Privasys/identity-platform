// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The browser's own `fetch` and `WebSocket`, over an {@link AppChannel}.
 *
 * An app whose code (or a library it embeds) calls `fetch` and opens
 * WebSockets itself can hand it these instead, and every call then goes
 * sealed after a wallet sign-in and direct otherwise, with nothing else to
 * change. Only requests to the channel's own app are carried: a URL for
 * another origin is refused, never sent in the clear.
 */

import type { AppChannel, AppWebSocket } from './types';

/** Statuses whose response has no body (fetch refuses one). */
const NULL_BODY = new Set([101, 103, 204, 205, 304]);

/** The path and query of `input` on the app at `host`, or an error for any other origin. */
function appPath(host: string, input: RequestInfo | URL): { path: string; url: string } {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const base = `https://${host}/`;
    let u: URL;
    try {
        u = new URL(raw, base);
    } catch {
        throw new TypeError(`fetch: ${raw} is not a URL`);
    }
    // Relative, or the app's own origin (a page the app serves itself).
    if (u.origin !== new URL(base).origin) {
        throw new TypeError(`fetch: ${u.origin} is not ${host}; this channel carries requests to its own app only`);
    }
    return { path: u.pathname + u.search, url: `https://${host}${u.pathname}${u.search}` };
}

/**
 * `fetch`, over the channel. Same arguments and the same `Response`:
 * status, headers and a streamed body. A body of any kind fetch takes
 * (string, bytes, Blob, FormData, URLSearchParams, a stream) is read in full
 * first, with the content type fetch would give it.
 */
export async function channelFetch(channel: AppChannel, host: string, input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const { path, url } = appPath(host, input);
    // The browser's own Request normalises method, headers and body, and
    // gives FormData and URLSearchParams their content type.
    const base = typeof input === 'object' && !(input instanceof URL) ? input : undefined;
    const req = new Request(url, { ...(base ? { method: base.method, headers: base.headers, body: base.body, duplex: 'half' } as RequestInit : {}), ...init, ...(init?.body instanceof ReadableStream ? { duplex: 'half' } as RequestInit : {}) });
    const hasBody = req.method !== 'GET' && req.method !== 'HEAD' && req.body !== null;
    const body = hasBody ? new Uint8Array(await req.arrayBuffer()) : undefined;
    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => { headers[k] = v; });
    const timeout = (init as { timeout?: number } | undefined)?.timeout;
    const r = await channel.stream(req.method, path, body, { headers, signal: init?.signal ?? base?.signal, ...(timeout !== undefined ? { timeout } : {}) });
    const out = new Headers();
    for (const [k, v] of Object.entries(r.headers)) {
        try { out.set(k, v); } catch { /* a header fetch would not let a page see */ }
    }
    if (NULL_BODY.has(r.status)) {
        r.body.cancel().catch(() => undefined);
        return new Response(null, { status: r.status, headers: out });
    }
    return new Response(r.body, { status: r.status, headers: out });
}

/**
 * Sockets that never opened in a row, per channel. A page that opens a new
 * socket as soon as one closes would otherwise loop against a channel that
 * cannot open any: the close of a socket that never opened is held back,
 * 0.5 s after the first such failure, doubling up to a minute. A socket that
 * opens resets it.
 */
const failedOpens = new WeakMap<AppChannel, number>();

/** How long to hold back the close of a socket that never opened, after `n` such failures. */
export function openFailurePause(n: number): number {
    return n <= 0 ? 0 : Math.min(60_000, 500 * 2 ** Math.min(n - 1, 7));
}

/** How {@link ChannelWebSocket} hands messages to the page. */
export interface ChannelWebSocketOptions {
    /**
     * The channel carries bytes. `'text'` decodes each message as UTF-8 and
     * delivers a string, as a socket that only ever sends text would;
     * `'binary'` (the default) delivers a Blob or an ArrayBuffer per
     * `binaryType`. Messages sent are carried as given: a string as UTF-8.
     */
    messages?: 'text' | 'binary';
    /** Fail the socket if it has not opened by then (ms, default 20 000). */
    openTimeout?: number;
}

/**
 * A browser `WebSocket`, over the channel: `readyState`, `send`, `close`,
 * `binaryType`, the `open`/`message`/`close`/`error` events (with
 * `addEventListener` and the `on…` properties) and the state constants. Code
 * written for `WebSocket` uses it unchanged.
 */
export class ChannelWebSocket extends EventTarget {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    readonly CONNECTING = 0;
    readonly OPEN = 1;
    readonly CLOSING = 2;
    readonly CLOSED = 3;

    readonly url: string;
    readonly protocol = '';
    readonly extensions = '';
    readyState = 0;
    binaryType: BinaryType = 'blob';
    bufferedAmount = 0;
    onopen: ((ev: Event) => unknown) | null = null;
    onmessage: ((ev: MessageEvent) => unknown) | null = null;
    onclose: ((ev: CloseEvent) => unknown) | null = null;
    onerror: ((ev: Event) => unknown) | null = null;

    private socket: AppWebSocket | null = null;
    private done = false;
    private readonly text: boolean;
    private readonly decoder = new TextDecoder();
    private timer: ReturnType<typeof setTimeout> | undefined;
    private unsubscribe: (() => void) | undefined;
    private readonly channel: AppChannel;

    constructor(channel: AppChannel, host: string, url: string | URL, opts: ChannelWebSocketOptions = {}) {
        super();
        this.channel = channel;
        const href = typeof url === 'string' ? url : url.href;
        const u = new URL(href.replace(/^ws(s?):/, 'http$1:'), `https://${host}/`);
        if (u.host !== host) {
            throw new SyntaxError(`WebSocket: ${u.host} is not ${host}; this channel carries sockets to its own app only`);
        }
        const path = u.pathname + u.search;
        this.url = `wss://${host}${path}`;
        this.text = opts.messages === 'text';
        // Listeners reach this socket through `ref` only, cut when it is
        // over: the channel may keep its callbacks for as long as it lives.
        const ref: { s: ChannelWebSocket | null } = { s: this };
        this.timer = setTimeout(() => {
            const s = ref.s;
            if (s && s.readyState === 0) {
                try { s.socket?.close(4008, 'open timed out'); } catch { /* ignore */ }
                s.finish(1006, 'the socket did not open in time', false, ref);
            }
        }, opts.openTimeout ?? 20_000);
        Promise.resolve()
            .then(() => channel.openWebSocket(path))
            .then((sock) => {
                const s = ref.s;
                if (!s || s.done) { try { sock.close(1000, 'closed before open'); } catch { /* ignore */ } return; }
                s.attach(sock, ref);
            }, (err: unknown) => ref.s?.finish(1006, String((err as Error)?.message ?? err), false, ref));
    }

    private attach(sock: AppWebSocket, ref: { s: ChannelWebSocket | null }): void {
        this.socket = sock;
        sock.ready.then(() => {
            const s = ref.s;
            if (!s || s.done) return;
            clearTimeout(s.timer);
            failedOpens.delete(s.channel);
            s.readyState = 1;
            s.fire(new Event('open'));
        }, (err: unknown) => ref.s?.finish(1006, String((err as Error)?.message ?? err), false, ref));
        this.unsubscribe = sock.onMessage((bytes) => {
            const s = ref.s;
            if (!s || s.readyState !== 1) return;
            const data = s.text ? s.decoder.decode(bytes)
                : s.binaryType === 'arraybuffer' ? bytes.slice().buffer : new Blob([bytes.slice()]);
            s.fire(new MessageEvent('message', { data }));
        });
        sock.onClose((info) => ref.s?.finish(info.code, info.reason, info.wasClean, ref));
        sock.onError(() => { const s = ref.s; if (s && !s.done) s.fire(new Event('error')); });
    }

    send(data: string | ArrayBufferLike | Blob | ArrayBufferView): void {
        if (this.readyState === 0) throw new DOMException('the socket is not open yet', 'InvalidStateError');
        if (this.readyState !== 1 || !this.socket) return;
        if (typeof data === 'string') this.socket.send(data);
        else if (data instanceof Blob) {
            const sock = this.socket;
            void data.arrayBuffer().then((b) => sock.send(new Uint8Array(b)));
        } else if (ArrayBuffer.isView(data)) this.socket.send(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
        else this.socket.send(new Uint8Array(data as ArrayBuffer));
    }

    close(code?: number, reason?: string): void {
        if (this.done) return;
        this.readyState = 2;
        try { this.socket?.close(code, reason); } catch { /* ignore */ }
        // A dead session never confirms the close: say it now.
        this.finish(code ?? 1000, reason ?? '', true, null);
    }

    private finish(code: number, reason: string, wasClean: boolean, ref: { s: ChannelWebSocket | null } | null): void {
        if (this.done) return;
        this.done = true;
        const opened = this.readyState >= 1;
        this.readyState = 3;
        clearTimeout(this.timer);
        try { this.unsubscribe?.(); } catch { /* ignore */ }
        this.socket = null;
        if (ref) ref.s = null;
        const fire = (): void => {
            if (!opened && !wasClean) this.fire(new Event('error'));
            this.fire(new CloseEvent('close', { code, reason, wasClean }));
        };
        // A socket the page closed itself is reported at once; one that
        // failed to open is paced (failedOpens).
        const failedToOpen = !opened && ref !== null;
        if (!failedToOpen) { queueMicrotask(fire); return; }
        const n = (failedOpens.get(this.channel) ?? 0) + 1;
        failedOpens.set(this.channel, n);
        const pause = openFailurePause(n - 1);
        if (pause > 0) setTimeout(fire, pause);
        else queueMicrotask(fire);
    }

    private fire(ev: Event): void {
        const handler = (this as unknown as Record<string, unknown>)[`on${ev.type}`];
        if (typeof handler === 'function') {
            try { (handler as (e: Event) => unknown).call(this, ev); } catch (e) { queueMicrotask(() => { throw e; }); }
        }
        this.dispatchEvent(ev);
    }
}
