// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The page-side API's types: the configuration of an {@link AuthFrame}, the
 * session it holds, the channels it opens to enclave apps, and its errors.
 */

import type { GateControls, GateOptions, GateState } from '../gate-headless';
import type { SocialProvider } from '../providers';
import type { AuthTheme } from '../theme';
import type { ChannelWebSocket, ChannelWebSocketOptions } from './web-compat';

/**
 * OIDC scope tokens. A scope is a coarse bundle of attributes (see the
 * `scope` field of the canonical referential). Every government-backed
 * `_id` attribute and every priced attribute is request-only: name it in
 * {@link AuthFrameConfig.attributes}. `offline_access` issues a refresh token.
 */
export type PrivasysScope = 'openid' | 'email' | 'profile' | 'phone' | 'identity' | 'offline_access';

/**
 * A gov-verified attribute disclosure: an enclave-signed SD-JWT VC
 * (`typ: dc+sd-jwt`) minted by the identity-verifier enclave from a
 * government document.
 *
 * Store {@link token} as the durable receipt: it is re-verifiable offline
 * (issuer JWKS at `{issuer}/.well-known/jwt-vc-issuer`) and its `evidence`
 * ties the claim to the attested enclave and the paid disclosure.
 */
export interface AttributeDisclosure {
    /** Canonical attribute key, e.g. `"age_over_18"`. */
    claim: string;
    /** Disclosed value from the credential payload (e.g. `true`, `"GBR"`). */
    value: unknown;
    /** Assurance level: `"gov"` for document-verified claims. */
    assurance?: string;
    /** Issuance evidence: `ivr`, `measurement`, `issuing_state`, `verified_at`, `voucher`. */
    evidence?: Record<string, unknown>;
    /** Credential issuer (the verifier enclave origin). */
    issuer?: string;
    /** Epoch seconds the credential was issued. */
    issuedAt?: number;
    /** Epoch seconds the credential expires; the stored token stays the
     *  receipt of what was verified at `issuedAt`. */
    expiresAt?: number;
    /** The raw SD-JWT VC. Persist this, not just the value. */
    token: string;
}

/** How a device sign-in or an operation approval ended without approval. */
export type GateOutcome = 'declined' | 'decline-failed' | 'approval-failed';

/** The person's session with this site's client. */
export interface Session {
    /** Access token for {@link AuthFrameConfig.audience} (or the client's default audience). */
    token: string;
    /** How the person signed in. */
    method: 'wallet' | 'passkey' | 'social';
    /** When {@link token} expires, epoch ms. */
    expiresAt: number;
    /** Gov-verified disclosures from the sign-in that created the session. */
    disclosures?: AttributeDisclosure[];
}

/** Why {@link AuthFrame.connect} failed. */
export class ConnectError extends Error {
    /** 'cancelled': the person dismissed the gate; 'timeout': it was not
     *  completed in time; 'failed': anything else. */
    readonly code: 'cancelled' | 'timeout' | 'failed';
    constructor(code: 'cancelled' | 'timeout' | 'failed', message: string) {
        super(message);
        this.name = 'ConnectError';
        this.code = code;
    }
}

/**
 * The sign-in was refused because the client's billing account cannot cover
 * the requested gov-verified attributes. The person was never prompted; top
 * up the account and retry. A {@link ConnectError} with code 'failed'.
 */
export class InsufficientCreditsError extends ConnectError {
    constructor(message?: string) {
        super('failed', message || 'Insufficient credits for the requested attributes');
        this.name = 'InsufficientCreditsError';
    }
}

/**
 * A page that draws its own sign-in buttons. The frame stays invisible and
 * runs every flow: it reports the options for this client, the page renders
 * them and starts one, and the frame reports the flow's progress. External
 * providers still sign in through a popup on the identity provider's origin,
 * which the page opens at the address the frame names. Passkeys are not
 * offered headless: a passkey needs a click inside the frame.
 */
export interface HeadlessGate {
    /** The options for this client. Draw them and keep `gate` to start the
     *  one the person chooses. Called again on every new sign-in attempt. */
    onOptions: (options: GateOptions, gate: GateControls) => void;
    /** Where the started flow is: `push-waiting`, `qr-scanning` (show
     *  `qrSvg`), `authenticating`, `success`, `error` (show `error`). */
    onState?: (state: GateState) => void;
    /**
     * The SDK's screens around the sealed channels, as data, for a page that
     * draws them with its own components (see {@link HeadlessScreen}).
     * Called with the screen to show, again whenever it changes (a countdown
     * every second), and with null when it goes. Without it a headless page
     * gets no screens, and reads {@link AppChannel.ended} and the errors.
     */
    onScreen?: (screen: HeadlessScreen | null) => void;
    /** The banner that leaves the page usable (a channel reconnecting on its
     *  own, an approval put off with "Not now"), or null when it goes. */
    onBanner?: (banner: HeadlessBanner | null) => void;
}

/**
 * One of the SDK's screens, for a headless page to draw with its own
 * components: the same words, buttons and flow as the SDK's own screens.
 * Every text is plain text. Callbacks may be called more than once; a call
 * on a screen that has gone does nothing.
 */
export interface HeadlessScreen {
    /**
     * Which screen: `new-version` (the app's code changed), `platform` (the
     * platform under it changed), `expired`, `invalid`, `first` (approval
     * needed, see `reason`), `spend`, `waiting` (on the phone),
     * `not-approved`, `unreachable` (the wallet could not be reached),
     * `restoring`, `busy`, `not-responding` (the enclave is restarting),
     * `signed-out`, `signed-in-again`, `update-needed`,
     * `signin-unavailable`, `no-credits`.
     */
    id: string;
    /** For an approval screen, the enclave's reason: `workload-changed`,
     *  `enc-changed`, `voucher-expired`, `voucher-invalid`, ..., or null. */
    reason?: string | null;
    /** The illustration that fits: `new-version`, `platform`, `phone`,
     *  `secure-channel`, `files-locked`, `not-approved`, `wait`,
     *  `session`, `update`, `share-more`. */
    art: string;
    /** The explanation (the left panel on laptops). */
    title: string;
    description: string;
    bullets: string[];
    /** The action side: the request line, a whole sentence with the app's
     *  name in it ("My App asks for your approval"). Draw it as it is. */
    requestLine: string;
    /** The request line's words after the app's name ("asks for your
     *  approval"), for a page that puts the name first itself. Kept for
     *  pages written before `requestLine`: in a language that puts the name
     *  elsewhere, it is the whole sentence, name included. */
    request: string;
    /** The heading and a line under it. */
    heading: string;
    text: string;
    steps?: { label: string; state: 'done' | 'now' | 'todo' }[];
    facts?: { label: string; value: string }[];
    /** Buttons, the first the main one; `wallet` marks one that asks the wallet. */
    actions: { key: string; label: string; hint?: string; wallet?: boolean; run: () => void }[];
    /** Smaller links: Not now, Cancel, Close. */
    links: { key: string; label: string; run: () => void }[];
    /** For a Close in the page's own chrome, when the screen can be closed. */
    close?: () => void;
}

/** The banner, for a headless page. */
export interface HeadlessBanner {
    text: string;
    action?: { key: string; label: string; run: () => void };
}

/** How the gate looks: shared by {@link AuthFrameConfig} and the identity provider's own gate. */
export interface GateAppearance {
    /** Shown on the gate and in the wallet. */
    appName: string;
    /**
     * Mount the gate inside this element instead of as a full-screen modal.
     * The gate sizes itself to its content. Implies `presentation: 'inline'`.
     */
    container?: HTMLElement;
    /** `'modal'` (default without a container), `'inline'` (default with
     *  one), or `'page'`: the whole two-column gate with `pitch`. */
    presentation?: 'modal' | 'inline' | 'page';
    /** Plain-text content for the left panel of a `'page'` gate: title
     *  (120), description (600), up to 5 bullets (200 each), https logo. */
    pitch?: { title?: string; description?: string; bullets?: string[]; logoUrl?: string };
    /** Your app's logo (https) and display name for the gate's header. */
    app?: { logoUrl?: string; displayName?: string };
    /** Theme tokens (font, colours, radius), used as given. The "Secured by
     *  Privasys ID" seal stays in every theme. */
    theme?: AuthTheme;
    /** `false` hides the terms line in `'inline'` and `'page'` gates. */
    legal?: boolean;
    /** Timeout of the gate in ms (default: 120 000). */
    timeout?: number;
    /** Origin of the identity provider (default: "https://privasys.id"). */
    authOrigin?: string;
    /** Path of the sign-in frame on the identity provider, starting and
     *  ending with "/" (default: "/auth/v1/", the frame of this major
     *  version). Another path serves another build of the frame, for
     *  testing it before it replaces the default. */
    framePath?: string;
    /** WebSocket URL of the wallet relay. */
    brokerUrl?: string;
}

export interface AuthFrameConfig extends GateAppearance {
    /**
     * This website's client at the identity provider, when it registered one.
     * Without it the site signs in as its own origin (`origin:https://…`):
     * the wallet shows the site's domain, and only the free, basic
     * attributes can be asked for. A registered client is needed for a
     * display name, priced attributes, app approvals and spending.
     */
    clientId?: string;
    /**
     * Enclave hosts the wallet approves within the sign-in itself: one tap
     * signs the person in and approves these apps, so {@link AuthFrame.app}
     * opens their sealed channels without asking again.
     */
    apps?: readonly string[];
    /** Scopes to request. `'openid'` is always included.
     *  @default ['openid', 'offline_access'] */
    scope?: readonly PrivasysScope[];
    /**
     * Canonical attribute keys to request by name, alongside the scope. For
     * a government-backed key this is the only way. A key the identity
     * provider does not know is dropped, not refused.
     * @example ['given_name_id', 'birthdate_id']
     */
    attributes?: readonly string[];
    /**
     * The audience of the session's token, for an app that authorises on it
     * (`app:<app id>`). The identity provider keeps no profile, so the first
     * token is the only one that can carry the person's name and email:
     * store what you need on first sight.
     */
    audience?: string;
    /** Which sign-in methods the gate offers, in this order. Defaults to all.
     *  `['wallet']` skips the menu and starts the wallet flow. */
    methods?: readonly ('wallet' | 'passkey' | 'social')[];
    /** Which external identity providers `'social'` offers, in this order:
     *  the shared ones and the client's own federation. Defaults to every
     *  provider the identity provider has for this client. */
    providers?: readonly SocialProvider[];
    /** Draw the gate yourself. `container`, `presentation`, `pitch`,
     *  `theme` and `legal` then have no effect. */
    headless?: HeadlessGate;
    /** Ask, at sign-in, to spend the person's credits under a monthly cap
     *  (in credits; 1 credit = £0.000001). Needs `apps`: the wallet shows
     *  the consent beside the app's attested identity. */
    spend?: { cap?: number };
    /** Opaque billing grant forwarded to the identity provider: the cost of
     *  any paid disclosure this sign-in triggers goes to the grant's issuer. */
    billingGrant?: string;
    /** Your privacy policy, shown when attributes are shared. */
    privacyPolicyUrl?: string;
    /**
     * Who draws the screens around the sealed channels: `'sdk'` (the
     * default) shows the SDK's own, in the gate's layout: the approval of an
     * updated app or platform, waiting on the phone, a busy or restarting
     * enclave, a session that ended, a page that needs an update, a sign-in
     * that cannot be reached. `'app'` leaves them to the page, which then
     * reads {@link AppChannel.ended}, `onApproval` and the errors. A
     * `headless` gate implies `'app'`, and so does an `onApproval` given to
     * app() or reconnect(), for that call.
     */
    screens?: 'sdk' | 'app';
    /**
     * Words of the SDK's screens, to reword or translate, keyed
     * `<screen>.<part>` (`new-version.heading`, `waiting.text`, ...) or by a
     * button's key (`approve`, `not-now`, `cancel`, ...). `{app}` is the
     * app's name. Plain text only.
     */
    screenTexts?: Partial<Record<string, string>>;
    /**
     * The language of the gate and the SDK's screens, as a BCP-47 tag
     * (`'fr'`, `'de-AT'`). Default: the browser's languages. A language
     * the SDK does not speak reads in English. Change it later with
     * {@link AuthFrame.setLocale}. The page picks a language only: the words
     * are Privasys's, and `screenTexts` still rewords the screens.
     */
    locale?: string;
}

/**
 * Why a channel stopped (its state is `signed-out`), and what brings it back.
 *
 * `needs: 'approval'`: the person is still signed in, but the wallet must
 * approve the app again. `reason`: `workload-changed` (the app was updated),
 * `enc-changed` (the platform under it changed), `voucher-expired`,
 * `voucher-invalid`, `no-voucher`, or another the enclave gives.
 *
 * `needs: 'sign-in'`: the Privasys ID session ended. `reason`: `signed-out`,
 * or `signed-in-again` (another sign-in replaced it, in another tab say).
 *
 * `needs: 'none'`: nothing the person does brings it back. Only for a host
 * that `app()` requires sealed headers for (`reason: 'headers-not-sealed'`,
 * see {@link SealedHeadersError}).
 *
 * Otherwise {@link AuthFrame.reconnect} (or the ready-made
 * {@link AuthFrame.reconnectPrompt}) brings the same channel back. Call it
 * from a click: it can put a request on the person's phone.
 */
export interface ChannelEnd {
    needs: 'approval' | 'sign-in' | 'none';
    reason: string;
}

/**
 * `app(host, { silent: true })` would have to ask the wallet: the app needs
 * the person's approval first. `reason` is null the first time, and says
 * what changed otherwise (see {@link ChannelEnd}).
 */
export class ApprovalRequiredError extends Error {
    readonly reason: string | null;
    constructor(reason: string | null) {
        // The message keeps its earlier form, which pages may already read.
        super(reason ? `approval-required:${reason}` : 'approval-required');
        this.name = 'ApprovalRequiredError';
        this.reason = reason;
    }
}

/**
 * `app(host, { requireSealedHeaders: true })`: the app cannot be reached with
 * the request's headers, method and query sealed. Nothing was sent to it.
 * `reason`:
 *
 * - `not-offered`: the app's answer offered no sealed headers. Its runtime is
 *   too old for them, or something on the way changed the answer. Retrying in
 *   a loop does not help.
 * - `frame`: the sign-in frame is too old to enforce it, or did not confirm it.
 * - `direct`: this session would reach the app over HTTPS, sealing nothing.
 *   A wallet sign-in is needed.
 */
export class SealedHeadersError extends Error {
    constructor(readonly host: string, readonly reason: 'not-offered' | 'frame' | 'direct') {
        super({
            'not-offered': `${host} did not offer sealed request headers, which this page requires`,
            frame: `the sign-in frame cannot guarantee sealed request headers for ${host}, which this page requires`,
            direct: `${host} would be reached directly, with nothing sealed: this page requires sealed request headers, so a wallet sign-in`,
        }[reason]);
        this.name = 'SealedHeadersError';
    }
}

/** How long a request waits for the app by default (ms): see {@link AppRequestInit}. */
export const DEFAULT_REQUEST_TIMEOUT = 60_000;

/**
 * The options of a request: fetch's, and `timeout`, how long to wait for the
 * app's answer in ms (for a stream, for its status and headers). Default
 * {@link DEFAULT_REQUEST_TIMEOUT}; 0 waits for ever. Long uploads and
 * downloads set more.
 */
export type AppRequestInit = RequestInit & { timeout?: number };

/**
 * The app did not answer within the request's `timeout`. The request may
 * still have reached it and run: do not repeat a write without checking.
 */
export class RequestTimeoutError extends Error {
    readonly timeout: number;
    constructor(timeout: number, what: string) {
        super(`${what}: no answer from the app within ${Math.round(timeout / 1000)} s; it may still have run`);
        this.name = 'RequestTimeoutError';
        this.timeout = timeout;
    }
}

/**
 * A request on a sealed channel got an answer the app did not seal. It came
 * from something on the way, so it says nothing about the app or its data.
 */
export class UnsealedAnswerError extends Error {
    /** The HTTP status of that answer. */
    readonly status: number;
    constructor(status: number) {
        super(`the answer was not sealed by the app (HTTP ${status})`);
        this.name = 'UnsealedAnswerError';
        this.status = status;
    }
}

/**
 * The enclave itself refused a request on a sealed channel, in place of the
 * app: the answer is sealed, and no app can produce it.
 */
export class RequestRefusedError extends Error {
    /** The HTTP status of the refusal. */
    readonly status: number;
    /** Why: 'invalid', 'too-large', 'response-too-large', 'replay',
     *  'already-accepted', 'resend-unknown' or 'resend-invalid'; or
     *  'resend-too-late', when the
     *  SDK did not send the request again because too much time had passed. */
    readonly code: string;
    /** Whether the app ran the request. 'unknown': it may have, so do not
     *  repeat a write without checking. */
    readonly ran: 'no' | 'yes' | 'unknown';
    constructor(status: number, code: string) {
        super(`the enclave refused the request (${code})`);
        this.name = 'RequestRefusedError';
        this.status = status;
        this.code = code;
        this.ran = code === 'invalid' || code === 'too-large' ? 'no'
            : code === 'response-too-large' ? 'yes' : 'unknown';
    }
}

/**
 * A response from an enclave app, whichever way it travelled.
 *
 * On a sealed channel, an answer the app did not seal gives its status only
 * when that is 401, 403, 429 or 5xx, with no body and no headers, and fails
 * the call with an {@link UnsealedAnswerError} otherwise. Anything on the way
 * can cause such a status, so never delete local data or sign the person out
 * because of it, and never resend a write by itself after a 5xx or a 401 that
 * is not sealed: the app may have run it, or may still.
 *
 * The SDK itself sends a request again, once, when such a 401 says that the
 * enclave has forgotten the session. The second copy names the first, and the
 * enclave runs only one of them; when it cannot tell, the call fails with a
 * {@link RequestRefusedError}. An enclave that restarted in between has no
 * record, and nor has one that still speaks version 1: give a write that must
 * never run twice a key the app can recognise it by.
 */
export interface AppResponse {
    status: number;
    headers: Record<string, string>;
    body: Uint8Array;
    transport: 'sealed' | 'direct';
}

/** A streamed response from an enclave app (server-sent events, chunks). */
export interface AppStreamResponse {
    status: number;
    headers: Record<string, string>;
    body: ReadableStream<Uint8Array>;
    transport: 'sealed' | 'direct';
}

/** A WebSocket to an enclave app: binary messages, sealed or direct. */
export interface AppWebSocket {
    /** Resolves when open; rejects if it closes first. */
    readonly ready: Promise<void>;
    readonly open: boolean;
    /** Bytes, a string or JSON. Sent once open, in order. */
    send(data: Uint8Array | ArrayBuffer | string | object): void;
    onMessage(cb: (data: Uint8Array) => void): () => void;
    onClose(cb: (info: { code: number; reason: string; wasClean: boolean }) => void): void;
    onError(cb: (err: Error) => void): void;
    close(code?: number, reason?: string): void;
}

/**
 * How the page reaches one enclave app: sealed for a wallet session, direct
 * (HTTPS with an audience token) otherwise. `state` is `ok`, `reconnecting`
 * (the SDK is re-establishing it on its own), or `signed-out` (it cannot
 * continue without the person: {@link AppChannel.ended} says why, and
 * {@link AuthFrame.reconnect} brings the same channel back).
 */
export interface AppChannel {
    readonly transport: 'sealed' | 'direct';
    /** `path` starts with "/" and may carry a query string; `body` is sent
     *  as is when bytes or a string, as JSON otherwise. */
    request(method: string, path: string, body?: unknown, init?: AppRequestInit): Promise<AppResponse>;
    stream(method: string, path: string, body?: unknown, init?: AppRequestInit): Promise<AppStreamResponse>;
    openWebSocket(path: string): Promise<AppWebSocket>;
    /**
     * The browser's `fetch`, to this app over this channel: same arguments,
     * same `Response`. Hand it to code that calls `fetch` itself (a library,
     * an embedded UI). A relative URL is the app's; a URL for another origin
     * is refused, never sent. Bound: pass `channel.fetch` as it is.
     */
    readonly fetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
    /**
     * A browser `WebSocket` to this app over this channel, for code written
     * for `WebSocket`. The channel carries bytes: `{ messages: 'text' }`
     * delivers each message as a string, for a socket that only sends text.
     */
    webSocket(url: string | URL, opts?: ChannelWebSocketOptions): ChannelWebSocket;
    readonly state: 'ok' | 'reconnecting' | 'signed-out';
    /** Why the channel is `signed-out`, when it is; null otherwise. */
    readonly ended: ChannelEnd | null;
    /** Called on every change of state, with {@link ended} when it stopped. */
    onState(cb: (state: 'ok' | 'reconnecting' | 'signed-out', ended: ChannelEnd | null) => void): () => void;
}
