// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * AuthFrame: the person's session with this site's client, and the channels
 * to the enclave apps they use. One per page.
 *
 * ```html
 * <script src="https://privasys.id/auth/v1/privasys-auth-client.iife.js"></script>
 * <script>
 *   const auth = new Privasys.AuthFrame({ clientId: 'my-site', appName: 'My Site' });
 *   const session = await auth.connect();
 *   const api = await auth.app('my-app.apps.privasys.org', { audience: 'app:<app id>' });
 *   const res = await api.request('GET', '/me');
 * </script>
 * ```
 *
 * The sign-in runs in a frame on the identity provider's origin, which keeps
 * the session in its own storage: shared by every tab of this site, and by
 * no other site. A hidden frame stays mounted for the page's life: it renews
 * the session, mints tokens, reports every change to the session, and holds
 * the keys of every sealed channel.
 */

import { FRAME_PATH } from './frame-path';
import { SEALED_HEADERS_PROTOCOL, SdkVersionError } from '../frame-protocol';
import { Channel, SealedBridge, directTransport } from './app-channel';
import { openGate, type GateResult, type GateRun } from './gate-frame';
import { approvalReason, appHost, channelState, parseView, sessionOf, widenedBy, type SessionView } from './session';
import { SessionFrame } from './session-frame';
import { ApprovalRequiredError, ConnectError, InsufficientCreditsError, SealedHeadersError, type AppChannel, type AuthFrameConfig, type ChannelEnd, type HeadlessGate, type Session } from './types';
import { showReconnectPrompt, type ReconnectPromptOptions } from './reconnect-prompt';
import { HeadlessScreens, Screens, drawable, type ScreenSurface, type ScreenView } from './screens';
import { approvalScreen, clock, screenCopy, word } from './screen-copy';
import { EN_GB_PAGE, setCatalogue } from '../i18n/page';
import { negotiate } from '../i18n/locales';
import { checkPack } from '../i18n/pack';

/** How long the wallet has to approve an app (the frame's own wait is 120 s). */
const APPROVAL_WAIT_MS = 120_000;
/** A restore that takes longer than this shows the "Connecting securely" screen. */
const RESTORING_AFTER_MS = 800;
/** Waits between tries of an enclave that does not answer. */
const UNREACHABLE_WAITS_MS = [2_000, 4_000, 8_000, 15_000, 30_000];

const DEFAULT_AUTH_ORIGIN = 'https://privasys.id';

export class AuthFrame {
    private readonly authOrigin: string;
    private readonly framePath: string;
    private config: Omit<AuthFrameConfig, 'container' | 'headless' | 'authOrigin' | 'framePath'> & { clientId: string };
    private container: HTMLElement | null;
    private readonly headless: HeadlessGate | null;
    private readonly frame: SessionFrame;
    private readonly sealed: SealedBridge;
    private current: Session | null = null;
    /** Whether the frame has reported the stored session yet. */
    private known = false;
    private loading: Promise<SessionView | null> | null = null;
    private readonly listeners = new Set<(s: Session | null) => void>();
    private gate: GateRun | null = null;
    private readonly channels = new Map<string, Channel>();
    private readonly opening = new Map<string, Promise<void>>();
    /** Hosts the wallet approved in this page's last sign-in, and how long
     *  their vouchers may take to land. */
    private readonly approvedAtSignIn = new Map<string, number>();
    private destroyed = false;
    /** The SDK's own screens; null when the page draws its own. */
    private readonly screens: ScreenSurface | null;
    /** Reconnects that run with the SDK's card, from the card on. */
    private reconnecting = 0;
    /** Channels that stopped while something else was on screen. */
    private readonly unshown = new Set<Channel>();
    /** Stopped channels the person declined to reconnect: the banner's. */
    private readonly declined = new Set<Channel>();
    /** How to close each card that waits for the person's answer. */
    private readonly unanswered = new Set<() => void>();
    /** Tries of a sign-in frame that did not load, for the retry's wait. */
    private loadTries = 0;

    constructor(config: AuthFrameConfig) {
        if (!config) throw new Error('AuthFrame: a config is required');
        if (config.clientId === undefined) {
            // No registered client: the site signs in as its own origin.
            const origin = globalThis.location?.origin;
            if (!origin || origin === 'null') {
                throw new Error('AuthFrame: a page with no origin needs a registered clientId');
            }
            config = { ...config, clientId: `origin:${origin}` };
        }
        if (typeof config.clientId !== 'string' || !config.clientId) {
            throw new Error('AuthFrame: clientId is a non-empty string');
        }
        if (config.locale !== undefined) checkLocale(config.locale);
        const { authOrigin, framePath, container, headless, ...rest } = config;
        if (framePath !== undefined && !/^\/([A-Za-z0-9_-]+\/)*$/.test(framePath)) {
            throw new Error('AuthFrame: framePath is a path that starts and ends with "/"');
        }
        this.framePath = framePath ?? FRAME_PATH;
        this.authOrigin = authOrigin ?? DEFAULT_AUTH_ORIGIN;
        this.container = container ?? null;
        this.headless = headless ?? null;
        this.config = { ...rest, clientId: config.clientId };
        this.frame = new SessionFrame(this.authOrigin, this.framePath, (data) => this.onFrameEvent(data));
        this.sealed = new SealedBridge(this.frame);
        // A headless page gets the screens as data when it asks for them
        // (onScreen); any other page gets them drawn, unless it draws its own.
        this.screens = config.screens === 'app' ? null
            : headless ? (headless.onScreen ? new HeadlessScreens({
                onScreen: headless.onScreen,
                ...(headless.onBanner ? { onBanner: headless.onBanner } : {}),
            }) : null)
            : new Screens({
            appName: config.app?.displayName || config.appName || config.clientId,
            ...(config.app ? { app: config.app } : {}),
            ...(config.theme ? { theme: config.theme } : {}),
            ...(config.legal === false ? { legal: false } : {}),
            ...(config.screenTexts ? { texts: config.screenTexts } : {}),
            // An inline gate's page keeps the screens in the same element.
            container: () => (this.config.presentation === 'inline' && drawable(this.container) ? this.container : null),
        });
        if (this.screens) this.screens.onHidden = () => this.lookAgain();
        const key = `${this.authOrigin}|${config.clientId}`;
        const live = (liveFrames.get(key) ?? 0) + 1;
        liveFrames.set(key, live);
        if (live > 1) {
            console.warn(`[privasys] ${live} AuthFrame instances are alive for ${config.clientId}; keep one per page and call app() on it for every enclave.`);
        }
    }

    /** The current session, kept in step across tabs; null when signed out
     *  or before the frame has reported it. */
    get session(): Session | null {
        return this.current;
    }

    /**
     * Be told of every change to the session: sign-in, renewal, sign-out and
     * expiry, from any tab of the site. Called once with the stored session
     * (or null) when the frame first reports it, then on each change.
     * Returns an unsubscribe function.
     */
    onSessionChange(cb: (session: Session | null) => void): () => void {
        this.listeners.add(cb);
        if (!this.known) void this.load().catch(() => undefined);
        return () => this.listeners.delete(cb);
    }

    /**
     * Restore the session silently, or run the gate (any method the
     * configuration offers). A stored session minted for fewer attributes or
     * scopes than the configuration asks for runs the gate, which asks the
     * wallet for the difference. Rejects with a {@link ConnectError}
     * (`cancelled`, `timeout`, `failed`); {@link InsufficientCreditsError}
     * is one.
     *
     * @param opts.container where to render the gate this time, for a page
     *   that mounted a new container since.
     * @param opts.attributes attributes this sign-in also needs (a step-up):
     *   they join the frame's `attributes`, and a session without them runs
     *   the gate, which asks the wallet for the difference.
     * @param opts.billingGrant a billing grant for this ceremony only.
     * @param opts.apps enclave hosts this ceremony also approves, for a page
     *   that learns them after the frame is made.
     * @param opts.methods the sign-in methods this ceremony offers, when it
     *   needs fewer than the configuration's (only the wallet can share
     *   certified attributes, for example).
     */
    async connect(opts?: {
        container?: HTMLElement;
        attributes?: readonly string[];
        billingGrant?: string;
        methods?: AuthFrameConfig['methods'];
        apps?: readonly string[];
    }): Promise<Session> {
        this.alive();
        if (opts?.container) this.container = opts.container;
        if (opts?.attributes?.length) {
            const merged = new Set([...(this.config.attributes ?? []), ...opts.attributes]);
            this.config = { ...this.config, attributes: [...merged] };
        }
        const view = await this.load().catch(keepVersionErrors);
        if (view && !widenedBy(this.config, view)) return this.current!;

        const result = await this.ceremony({
            ...(opts?.billingGrant ? { billingGrant: opts.billingGrant } : {}),
            ...(opts?.methods?.length ? { methods: [...opts.methods] } : {}),
            ...(opts?.apps?.length ? { apps: [...new Set([...(this.config.apps ?? []), ...opts.apps])] } : {}),
        });
        if (!result.accessToken) throw new ConnectError('failed', 'The sign-in returned no session');
        for (const host of result.apps?.hosts ?? []) this.approvedAtSignIn.set(host, result.apps!.waitMs);
        this.apply({
            token: result.accessToken,
            method: result.method ?? 'passkey',
            requestedAttributes: [...(this.config.attributes ?? [])],
            scope: this.scopeString(),
        });
        // The persistent frame takes over the new session's renewal.
        await this.frame.call({ type: 'privasys:check-session', clientId: this.config.clientId }, 'privasys:session', 15_000)
            .catch(() => undefined);
        return this.current!;
    }

    /**
     * The session's token, or one minted for `audience` (another service's
     * audience, or `app:<app id>`), without replacing the session's own.
     */
    async token(audience?: string): Promise<string> {
        const session = await this.signedIn();
        if (!audience) return session.token;
        const r = await this.frame.call(
            { type: 'privasys:get-token-for-audience', clientId: this.config.clientId, audience },
            'privasys:token-for-audience:response',
            20_000,
        );
        if (typeof r.error === 'string') throw new Error(r.error);
        if (typeof r.accessToken !== 'string') throw new Error('malformed response from the sign-in frame');
        return r.accessToken;
    }

    /**
     * Renew the session now, for a page that knows what the person may do
     * has changed (a role granted, an account switched). At most one renewal
     * per 10 s: a later call waits for the interval, then renews.
     */
    async renew(): Promise<Session> {
        await this.signedIn();
        const r = await this.frame.call(
            { type: 'privasys:renew-session', clientId: this.config.clientId },
            'privasys:renew-session:response',
            30_000,
        );
        if (typeof r.error === 'string') throw new Error(r.error);
        const view = parseView(r.session);
        if (!view) throw new Error('malformed response from the sign-in frame');
        this.apply(view);
        return this.current!;
    }

    /** End this client's session on this site, in every tab. */
    async signOut(): Promise<void> {
        this.alive();
        await this.frame.call({ type: 'privasys:clear-session', clientId: this.config.clientId }, 'privasys:session-cleared', 10_000)
            .catch(() => undefined);
        this.apply(null);
    }

    /**
     * The channel to the enclave app at `host` (a host name, no scheme). The
     * same host gives the same channel; a channel whose state is
     * `signed-out` is re-established by calling app() again.
     *
     * A wallet session reaches the app sealed: from the session's approval
     * for the host, or, without one, after one tap in the wallet
     * (`onApproval` is called while it waits, with null the first time and
     * the reason after a change: `enc-changed`, `workload-changed`,
     * `voucher-expired`). Any other session reaches it directly, over HTTPS
     * with a token for `audience`, which it then requires (`app:<app id>`).
     *
     * `transport: 'direct'` reaches the app over HTTPS whatever the sign-in
     * method, for an app served on a name that only takes direct calls.
     *
     * `silent: true` never asks the wallet: without an approval for the
     * host, app() rejects with `approval-required` (and the reason after a
     * change), for channels a page sets up in the background.
     *
     * `requireSealedHeaders: true` reaches the app only over a session that
     * seals the request's headers, method and query as well as its body, and
     * rejects with a {@link SealedHeadersError} otherwise, before anything is
     * sent. It then holds for this host as long as this AuthFrame lives, in
     * later app() and reconnect() calls too. Set it for a host whose runtime
     * always offers them.
     */
    async app(host: string, opts?: {
        audience?: string;
        onApproval?: (reason: string | null) => void;
        transport?: 'direct';
        silent?: boolean;
        requireSealedHeaders?: boolean;
    }): Promise<AppChannel> {
        this.alive();
        const name = appHost(host);
        let channel = this.channels.get(name);
        if (!channel) {
            channel = new Channel(name);
            this.channels.set(name, channel);
        }
        if (opts?.audience) channel.audience = opts.audience;
        if (opts?.requireSealedHeaders) channel.requireSealedHeaders = true;
        const session = await this.signedIn();
        if (channel.requireSealedHeaders && (session.method !== 'wallet' || opts?.transport === 'direct')) {
            throw new SealedHeadersError(name, 'direct');
        }
        if (session.method === 'wallet' && opts?.transport !== 'direct') {
            if (!channel.live('sealed')) await this.openSealed(channel, opts?.onApproval, opts?.silent === true);
            return channel;
        }
        // A channel the page holds as sealed stays sealed: the same object
        // never carries its traffic over HTTPS instead.
        if (channel.openedOver === 'sealed') {
            throw new ConnectError('failed', `AuthFrame: the channel to ${name} is sealed, and this sign-in can only reach it directly: sign in with the wallet to reopen it`);
        }
        const audience = channel.audience;
        if (!audience) {
            throw new Error('AuthFrame: app() needs an audience (normally app:<app id>) for a direct channel');
        }
        if (!channel.live('direct')) channel.use(directTransport(name, () => this.token(audience)));
        return channel;
    }

    /**
     * Link a Privasys ID to a person signed in to your app another way. The
     * gate opens as a modal limited to the wallet; once approved, resolves
     * with an ID token for your client. Your server verifies its signature,
     * `aud` (your client id), `exp`, `nonce` (the value passed here) and that
     * `amr` contains `"webauthn"`; its `sub` is the person's Privasys ID
     * under your client. The page's session is neither read nor replaced.
     *
     * @param nonce 16 to 256 URL-safe characters, single use, made by your server.
     */
    async linkIdentity(nonce: string): Promise<string> {
        this.alive();
        if (!/^[A-Za-z0-9._~-]{16,256}$/.test(nonce)) {
            throw new Error('AuthFrame: linkIdentity needs a nonce of 16 to 256 URL-safe characters');
        }
        const result = await this.ceremony({ link: { nonce }, presentation: 'modal' }, true);
        if (!result.linked || !result.idToken) throw new Error('AuthFrame: the identity provider did not return a link');
        return result.idToken;
    }

    /**
     * Bring the channel to `host` back after it stopped (see
     * {@link AppChannel.ended}): a sign-in in the gate when the Privasys ID
     * session ended (in `container` when given), then the wallet's approval
     * of the app when it needs one (`onApproval` is called while it waits,
     * with the reason). Call it from a click: it can put a request on the
     * person's phone, which must never happen while nobody is watching.
     *
     * It resolves only with the same channel object the page already holds,
     * so code that kept it carries on, and never with a weaker one: a channel
     * that was sealed comes back sealed or not at all. A sign-in that could
     * only reach the app directly (a passkey, say, where the wallet was used
     * before) rejects with a {@link ConnectError} 'failed' and leaves the
     * channel as it was, stopped.
     */
    async reconnect(host: string, opts?: { onApproval?: (reason: string | null) => void; container?: HTMLElement }): Promise<AppChannel> {
        this.alive();
        const name = appHost(host);
        const before = this.channels.get(name);
        const wasSealed = before?.openedOver === 'sealed';
        if (!this.current) await this.connect(opts?.container ? { container: opts.container } : undefined);
        // Checked before app(): it would otherwise swap the channel the page
        // holds onto a direct transport.
        if (wasSealed && this.current?.method !== 'wallet') {
            throw new ConnectError('failed', `the channel to ${name} was sealed, and this sign-in can only reach it directly: sign in with the wallet to reconnect it`);
        }
        const channel = await this.app(name, opts?.onApproval ? { onApproval: opts.onApproval } : undefined);
        if (before && channel !== before) throw new ConnectError('failed', `the channel to ${name} came back as another object`);
        if (wasSealed && channel.transport !== 'sealed') {
            throw new ConnectError('failed', `the channel to ${name} was sealed and would come back direct`);
        }
        return channel;
    }

    /**
     * {@link reconnect}, with its own screen: a card in the gate's theme that
     * says why the channel stopped, a Reconnect button, and what the person
     * should do while the wallet is asked. Resolves with the channel once it
     * works again; rejects with a {@link ConnectError} 'cancelled' when the
     * person closes the card. Without `container` the card covers the page.
     */
    reconnectPrompt(host: string, opts?: ReconnectPromptOptions): Promise<AppChannel> {
        this.alive();
        const name = appHost(host);
        const ended = this.channels.get(name)?.ended ?? (this.current ? null : { needs: 'sign-in', reason: 'signed-out' } as ChannelEnd);
        // The SDK's screens, unless the page placed the card itself.
        if (this.screens && !opts?.container) return this.reconnectScreen(name, ended, opts?.signInContainer);
        return showReconnectPrompt({
            appName: this.config.appName,
            theme: this.config.theme,
            ended,
            reconnect: (onApproval) => this.reconnect(name, { onApproval, ...(opts?.signInContainer ? { container: opts.signInContainer } : {}) }),
            ...opts,
        });
    }

    /**
     * Ask the person to approve an operation on a key of an app this site
     * stands for, such as letting an updated version of the app open its data
     * key. `request` is the approval request your control plane made (the
     * body of privasys.id's /fido2/vault-approval/begin). The gate shows the
     * approval and the wait on the phone; the wallet card shows what the
     * approval binds. Resolves with the approval token, bound to that one
     * operation. Needs a session signed in with the Privasys Wallet;
     * privasys.id refuses a key of an app this site's client does not stand
     * for, from a page that is not the client's, and a second approval while
     * one is open. Rejects with a {@link ConnectError}: 'cancelled' when the
     * person closes or declines it, 'failed' otherwise. Call it from a click.
     */
    async approve(request: Record<string, unknown>): Promise<string> {
        this.alive();
        const session = await this.signedIn();
        if (session.method !== 'wallet') {
            throw new ConnectError('failed', 'AuthFrame: approve() needs a session signed in with the Privasys Wallet');
        }
        const result = await this.ceremony({ appApproval: { request } });
        if (result.outcome === 'declined') throw new ConnectError('cancelled', 'The approval was declined');
        if (!result.approved || !result.approvalToken) throw new ConnectError('failed', 'The approval was not completed');
        return result.approvalToken;
    }

    /** Cancel the gate in progress, if any: connect() rejects with 'cancelled'. */
    cancel(): void {
        this.gate?.cancel();
    }

    /** Remove every frame and close every channel. */
    destroy(): void {
        if (this.destroyed) return;
        this.destroyed = true;
        this.gate?.cancel();
        this.screens?.hide();
        this.screens?.banner(null);
        this.sealed.close();
        this.frame.destroy();
        for (const ch of this.channels.values()) ch.setState('signed-out');
        const key = `${this.authOrigin}|${this.config.clientId}`;
        const live = (liveFrames.get(key) ?? 1) - 1;
        if (live > 0) liveFrames.set(key, live);
        else liveFrames.delete(key);
    }

    // ── internals ───────────────────────────────────────────────────────

    private alive(): void {
        if (this.destroyed) throw new Error('AuthFrame: destroyed');
    }

    private scopeString(): string {
        return (this.config.scope ?? ['openid', 'offline_access']).join(' ');
    }

    /** Ask the persistent frame for the stored session (and to watch it). */
    private load(): Promise<SessionView | null> {
        if (this.loading) return this.loading;
        const p = this.frame.call({ type: 'privasys:check-session', clientId: this.config.clientId }, 'privasys:session', 15_000)
            .then((r) => {
                const view = parseView(r.session);
                if (this.loadTries) this.screens?.hide();
                this.loadTries = 0;
                this.apply(view);
                return view;
            }, (err: unknown) => {
                this.loadFailed(err);
                throw err;
            })
            .finally(() => { if (this.loading === p) this.loading = null; });
        this.loading = p;
        return p;
    }

    /** The current session, from the frame if not known yet; throws when signed out. */
    private async signedIn(): Promise<Session> {
        this.alive();
        if (!this.known) await this.load().catch(keepVersionErrors);
        if (!this.current) throw new Error('AuthFrame: not signed in; call connect() first');
        return this.current;
    }

    /** Take a reported session as the current one, and tell the listeners
     *  when it changed (or is reported for the first time). */
    private apply(view: SessionView | null): void {
        const first = !this.known;
        this.known = true;
        const before = this.current?.token ?? null;
        const after = view?.token ?? null;
        if (before === after && !first) return;
        if (before !== after) this.current = view ? sessionOf(view, this.current) : null;
        if (!view) for (const ch of this.channels.values()) ch.setState('signed-out', { needs: 'sign-in', reason: 'signed-out' });
        for (const cb of this.listeners) {
            try { cb(this.current); } catch { /* isolate listener errors */ }
        }
    }

    /**
     * Use another language for the gate and the SDK's screens: a BCP-47 tag
     * such as `'fr'`. An open gate is drawn again in it. A language the SDK
     * does not speak reads in English.
     */
    setLocale(locale: string): void {
        this.alive();
        checkLocale(locale);
        this.config = { ...this.config, locale };
        this.askTexts();
        this.gate?.setLocale(locale);
    }

    /** Ask the frame for the screens' words in the page's language. */
    private askTexts(): void {
        if (this.config.screens === 'app' && !this.headless?.onScreen) return;
        void this.frame.post({ type: 'privasys:locale', locale: this.config.locale ?? null, clientId: this.config.clientId })
            .catch(() => undefined);
    }

    private onFrameEvent(data: Record<string, unknown>): void {
        if (data.type === 'privasys:ready') {
            this.askTexts();
            return;
        }
        if (data.type === 'privasys:texts') {
            // The frame's words for the screens, checked like a pack: the
            // page's English keys exactly, plain text, the same placeholders.
            const texts = checkPack(data.texts, EN_GB_PAGE);
            if (texts) setCatalogue(texts, negotiate(data.locale));
            return;
        }
        if (data.type === 'privasys:session-changed') {
            if (data.clientId === this.config.clientId) this.apply(parseView(data.session));
            return;
        }
        if (data.type === 'privasys:session:state') {
            const channel = this.channels.get(String(data.host));
            if (channel?.transport === 'sealed') {
                channel.setState(channelState(data.status), channelEnd(data.status, data.reason));
                this.channelChanged(channel);
            }
            return;
        }
        this.sealed.handle(data);
    }

    /** Run the gate once; failures become {@link ConnectError}s. */
    private async ceremony(extra: Record<string, unknown>, modal = false): Promise<GateResult> {
        try {
            return await this.ceremonyOnce(extra, modal);
        } catch (err) {
            if (err instanceof InsufficientCreditsError && this.screens) {
                const screens = this.screens;
                screens.show({
                    ...this.copy('no-credits'),
                    actions: [{ key: 'close', label: this.w('close'), run: () => screens.hide() }],
                }, () => screens.hide());
            }
            throw err;
        }
    }

    private async ceremonyOnce(extra: Record<string, unknown>, modal: boolean): Promise<GateResult> {
        if (this.gate) throw new ConnectError('failed', 'AuthFrame: a sign-in is already in progress');
        const c = this.config;
        // A container that cannot draw (removed from the page, or hidden)
        // would show nothing: fall back to the gate's own presentation.
        const container = modal || !drawable(this.container) ? null : this.container;
        const run = openGate({
            authOrigin: this.authOrigin,
            framePath: this.framePath,
            container,
            headless: modal ? null : this.headless,
            config: {
                appName: c.appName,
                clientId: c.clientId,
                scope: this.scopeString(),
                ...(c.attributes ? { attributes: [...c.attributes] } : {}),
                ...(c.audience ? { audience: c.audience } : {}),
                ...(c.methods ? { methods: [...c.methods] } : {}),
                ...(c.providers ? { providers: [...c.providers] } : {}),
                presentation: c.presentation ?? (container ? 'inline' : 'modal'),
                ...(c.pitch ? { pitch: c.pitch } : {}),
                ...(c.app ? { app: c.app } : {}),
                ...(c.theme ? { theme: c.theme } : {}),
                ...(c.legal === false ? { legal: false } : {}),
                ...(c.timeout ? { timeout: c.timeout } : {}),
                ...(c.brokerUrl ? { brokerUrl: c.brokerUrl } : {}),
                ...(c.privacyPolicyUrl ? { privacyPolicyUrl: c.privacyPolicyUrl } : {}),
                ...(c.billingGrant ? { billingGrant: c.billingGrant } : {}),
                ...(c.spend ? { spend: c.spend } : {}),
                ...(c.apps?.length ? { apps: [...c.apps] } : {}),
                ...(c.locale ? { locale: c.locale } : {}),
                ...extra,
            },
        });
        this.gate = run;
        try {
            return await run.done;
        } catch (err) {
            if (err instanceof ConnectError) throw err;
            const msg = err instanceof Error ? err.message : String(err);
            if (msg === 'Authentication cancelled') throw new ConnectError('cancelled', msg);
            if (/timeout|timed out/i.test(msg)) throw new ConnectError('timeout', msg);
            throw new ConnectError('failed', msg);
        } finally {
            this.gate = null;
            this.lookAgain();
        }
    }

    /** Establish the sealed channel of a host, once at a time. */
    private openSealed(channel: Channel, onApproval?: (reason: string | null) => void, silent = false): Promise<void> {
        const pending = this.opening.get(channel.host);
        // One that started before the page required sealed headers may end
        // without them: it is waited for, then asked again.
        if (pending) return !channel.requireSealedHeaders ? pending
            : pending.then(() => channel.live('sealed') ? undefined : this.openSealed(channel, onApproval, silent));
        const p = this.establishSealed(channel, onApproval, silent).finally(() => this.opening.delete(channel.host));
        this.opening.set(channel.host, p);
        return p;
    }

    private async establishSealed(channel: Channel, onApproval: ((reason: string | null) => void) | undefined, silent: boolean): Promise<void> {
        const host = channel.host;
        // Before anything goes to the frame: an older one would ignore it.
        if (channel.requireSealedHeaders && !(await this.frame.speaks(SEALED_HEADERS_PROTOCOL))) {
            throw new SealedHeadersError(host, 'frame');
        }
        const waitMs = this.approvedAtSignIn.get(host) ?? 0;
        this.approvedAtSignIn.delete(host);
        // The SDK's screens, unless the page asked to be told itself
        // (onApproval) or nothing may be shown (silent).
        const screens = !silent && !onApproval ? this.screens : null;
        const restoring = screens ? setTimeout(() => {
            if (!screens.showing && !this.destroyed) screens.show(this.restoringView());
        }, RESTORING_AFTER_MS) : null;
        try {
            let r = await this.resume(host, { spend: !!this.config.spend, waitMs });
            if (r.error === 'rate-limited') {
                if (screens) {
                    r = await this.waitBusy(screens, host);
                } else {
                    // The enclave budgets bootstraps per minute: wait it out once.
                    await new Promise((res) => setTimeout(res, 15_000));
                    r = await this.resume(host, { spend: !!this.config.spend, waitMs: 0 });
                }
            }
            if (r.error === 'unavailable' && screens) r = await this.waitUnreachable(screens, host);
            if (r.error) {
                if (r.error === 'headers-not-sealed') throw new SealedHeadersError(host, 'not-offered');
                const reason = approvalReason(r.error, r.reason);
                if (reason === undefined) throw new Error(r.reason ? `${r.error}:${r.reason}` : r.error);
                if (silent) throw new ApprovalRequiredError(reason);
                const spending = reason === 'spend-consent-required';
                if (screens) {
                    if (restoring) clearTimeout(restoring);
                    await this.askApproval(screens, host, reason);
                    // A wallet too old to add the consent approved the app
                    // alone: a sign-in with the wallet asks for it.
                    if (spending) {
                        r = await this.resume(host, { spend: true, waitMs: 0 });
                        if (r.error === 'rejected' && r.reason === 'spend-consent-required') {
                            await this.askApproval(screens, host, reason, { signIn: true });
                        }
                    }
                } else {
                    onApproval?.(reason);
                    const v = await this.frame.call(
                        { type: 'privasys:voucher-request', clientId: this.config.clientId, host, appName: this.config.appName },
                        'privasys:voucher-request:response',
                        150_000,
                    );
                    if (typeof v.error === 'string') throw new Error(v.error);
                }
                // A sign-in made from the screen approved the app with it: its
                // approval can land a moment after.
                const waitMs = this.approvedAtSignIn.get(host) ?? 0;
                this.approvedAtSignIn.delete(host);
                r = await this.resume(host, { spend: spending, waitMs });
                if (r.error === 'headers-not-sealed') throw new SealedHeadersError(host, 'not-offered');
                if (r.error) throw new Error(r.reason ? `${r.error}:${r.reason}` : r.error);
            }
            // Required only since: openSealed() asks again, with it.
            if (r.required && !r.sealedHeaders) throw new SealedHeadersError(host, 'frame');
            channel.use(this.sealed.transport(host), r.sealedHeaders);
            this.drawBanner();
        } finally {
            if (restoring) clearTimeout(restoring);
            screens?.hide();
        }
    }

    // ── the SDK's screens ───────────────────────────────────────────────

    private copy(id: string, extra?: Record<string, string>) {
        return screenCopy(id, this.screenAppName(), this.config.screenTexts, extra);
    }

    private w(key: string): string {
        return word(key, this.screenAppName(), this.config.screenTexts);
    }

    private screenAppName(): string {
        return this.config.app?.displayName || this.config.appName || this.config.clientId;
    }

    private restoringView(): ScreenView {
        return {
            ...this.copy('restoring'),
            steps: [[this.w('step-signed-in'), 'done'], [this.w('step-checked'), 'now'], [this.w('step-channel'), 'todo']],
        };
    }

    /**
     * Ask the wallet to approve `host` again, the SDK's way: say why, ask
     * only after the person's tap, show the wait with its countdown, and the
     * outcome. Resolves once the wallet approved; rejects with a
     * {@link ConnectError} 'cancelled' when the person declines here.
     */
    private askApproval(screens: ScreenSurface, host: string, reason: string | null, opts?: { signIn?: boolean }): Promise<void> {
        const id = approvalScreen(reason);
        // The consent to spend rides the approval (the wallet asks for it with
        // the app's identity as it resolves it): the page's cap, or the
        // wallet's suggestion.
        const spend = id === 'spend' ? { spend: this.config.spend?.cap ? { cap: this.config.spend.cap } : true } : {};
        return new Promise<void>((resolve, reject) => {
            let attempt = 0;
            let ticker: ReturnType<typeof setInterval> | null = null;
            const stop = (): void => { if (ticker) clearInterval(ticker); ticker = null; };
            const cancel = (): void => {
                this.unanswered.delete(cancel);
                attempt++;
                stop();
                screens.hide();
                reject(new ConnectError('cancelled', 'The approval was not given'));
            };
            const ask = (): void => {
                this.unanswered.delete(cancel);
                const my = ++attempt;
                const deadline = Date.now() + APPROVAL_WAIT_MS;
                const waiting = (): void => {
                    if (my !== attempt) return;
                    screens.show({
                        ...this.copy('waiting'),
                        facts: [[this.w('time-left'), clock(deadline - Date.now())]],
                        actions: [{ key: 'send-again', label: this.w('send-again'), run: ask }],
                        links: [{ key: 'cancel', label: this.w('cancel'), run: cancel }],
                    }, cancel);
                };
                stop();
                waiting();
                ticker = setInterval(waiting, 1_000);
                this.frame.call(
                    { type: 'privasys:voucher-request', clientId: this.config.clientId, host, appName: this.config.appName, ...spend },
                    'privasys:voucher-request:response',
                    APPROVAL_WAIT_MS + 30_000,
                ).then((v) => {
                    if (my !== attempt) return;
                    stop();
                    if (typeof v.error !== 'string') { resolve(); return; }
                    const unreachable = v.error === 'no-push' || v.error === 'no-session' || v.error.startsWith('push failed');
                    const again = { key: unreachable ? 'try-again' : 'ask-again', label: this.w(unreachable ? 'try-again' : 'ask-again'), wallet: true, hint: this.w('approve-hint'), run: ask };
                    // Nothing can reach the phone from here: a sign-in, with
                    // its QR code, approves the app and lets this browser
                    // reach the phone again. Asking again would fail the
                    // same way, unless it was the push itself that failed.
                    const signIn = { key: 'sign-in', label: this.w('sign-in'), wallet: true, run: () => {
                        this.unanswered.delete(cancel);
                        attempt++;
                        screens.hide();
                        this.signInAgain(host).then(() => resolve(), reject);
                    } };
                    this.unanswered.add(cancel);
                    screens.show({
                        ...this.copy(unreachable ? 'unreachable' : 'not-approved'),
                        actions: !unreachable ? [again] : v.error.startsWith('push failed') ? [again, signIn] : [signIn],
                        links: [{ key: 'close', label: this.w('close'), run: cancel }],
                    }, cancel);
                }, () => {
                    if (my !== attempt) return;
                    stop();
                    this.unanswered.add(cancel);
                    screens.show({
                        ...this.copy('not-approved'),
                        actions: [{ key: 'ask-again', label: this.w('ask-again'), wallet: true, hint: this.w('approve-hint'), run: ask }],
                        links: [{ key: 'close', label: this.w('close'), run: cancel }],
                    }, cancel);
                });
            };
            this.unanswered.add(cancel);
            if (id === 'spend' && opts?.signIn) {
                // The wallet could not add the consent to the approval: a
                // sign-in with the wallet asks for it.
                screens.show({
                    ...this.copy('spend'),
                    reason,
                    actions: [{ key: 'sign-in', label: this.w('sign-in'), wallet: true, run: () => {
                        this.unanswered.delete(cancel);
                        attempt++;
                        screens.hide();
                        this.signInAgain().then(() => resolve(), reject);
                    } }],
                    links: [{ key: 'not-now', label: this.w('not-now'), run: cancel }],
                }, cancel);
                return;
            }
            screens.show({
                ...this.copy(id),
                reason,
                actions: [{ key: 'approve', label: this.w('approve'), hint: this.w('approve-hint'), wallet: true, run: ask }],
                links: [{ key: 'not-now', label: this.w('not-now'), run: cancel }],
            }, cancel);
        });
    }

    /** The enclave limits how often a session reopens: wait it out, with a countdown. */
    private waitBusy(screens: ScreenSurface, host: string): Promise<{ error?: string; reason?: string; required: boolean; sealedHeaders: boolean }> {
        return this.retryWithCountdown(screens, host, 'busy', () => 15_000, 'rate-limited', 8, false);
    }

    /** The enclave does not answer: try again with longer waits, and let the person try now. */
    private waitUnreachable(screens: ScreenSurface, host: string): Promise<{ error?: string; reason?: string; required: boolean; sealedHeaders: boolean }> {
        return this.retryWithCountdown(screens, host, 'not-responding',
            (n) => UNREACHABLE_WAITS_MS[Math.min(n, UNREACHABLE_WAITS_MS.length - 1)], 'unavailable', Infinity, true);
    }

    private retryWithCountdown(
        screens: ScreenSurface, host: string, id: string, waitFor: (n: number) => number,
        while_: string, tries: number, tryNow: boolean,
    ): Promise<{ error?: string; reason?: string; required: boolean; sealedHeaders: boolean }> {
        return new Promise((resolve, reject) => {
            let n = 0;
            let ticker: ReturnType<typeof setInterval> | null = null;
            let timer: ReturnType<typeof setTimeout> | null = null;
            let done = false;
            const clear = (): void => {
                if (ticker) clearInterval(ticker);
                if (timer) clearTimeout(timer);
                ticker = timer = null;
            };
            const cancel = (): void => {
                if (done) return;
                done = true;
                clear();
                screens.hide();
                reject(new ConnectError('cancelled', `${host}: closed while waiting`));
            };
            const attempt = (): void => {
                clear();
                this.resume(host, { spend: !!this.config.spend, waitMs: 0 }).then((r) => {
                    if (done) return;
                    if (r.error !== while_ || ++n >= tries) { done = true; resolve(r); return; }
                    wait();
                }, (err: unknown) => {
                    if (done) return;
                    done = true;
                    reject(err);
                });
            };
            const wait = (): void => {
                const until = Date.now() + waitFor(n);
                const draw = (): void => {
                    if (this.destroyed) { cancel(); return; }
                    screens.show({
                        ...this.copy(id, { time: clock(until - Date.now()) }),
                        ...(tryNow ? { actions: [{ key: 'try-now', label: this.w('try-now'), run: attempt }] } : {}),
                        links: [{ key: 'cancel', label: this.w('cancel'), run: cancel }],
                    }, cancel);
                };
                draw();
                ticker = setInterval(draw, 1_000);
                timer = setTimeout(attempt, until - Date.now());
            };
            wait();
        });
    }

    /** A sign-in with the gate, even when a session is stored (to ask the wallet again). */
    private async signInAgain(host?: string): Promise<void> {
        // The app that waits is approved within the sign-in, beside the page's own.
        const apps = host ? [host, ...(this.config.apps ?? []).filter((h) => h !== host)] : undefined;
        const result = await this.ceremony(apps ? { apps } : {});
        if (!result.accessToken) throw new ConnectError('failed', 'The sign-in returned no session');
        for (const host of result.apps?.hosts ?? []) this.approvedAtSignIn.set(host, result.apps!.waitMs);
        this.apply({
            token: result.accessToken,
            method: result.method ?? 'passkey',
            requestedAttributes: [...(this.config.attributes ?? [])],
            scope: this.scopeString(),
        });
        await this.frame.call({ type: 'privasys:check-session', clientId: this.config.clientId }, 'privasys:session', 15_000)
            .catch(() => undefined);
    }

    /**
     * A sealed channel changed state on its own (the frame's report). With
     * the SDK's screens: a banner while it reconnects, and the card that
     * explains why when it stopped. Nothing reaches the phone without a tap.
     * A stop behind another screen or the gate is shown once that closes,
     * and one the person declined stays in the banner while it lasts.
     */
    private channelChanged(channel: Channel): void {
        const screens = this.screens;
        if (!screens || this.destroyed) return;
        if (channel.state === 'reconnecting') { screens.banner(this.w('banner')); return; }
        // Nothing the person could do would bring a channel back that needs
        // none: the page hears why.
        // And one the person declined has its banner already.
        if (!stopped(channel) || this.declined.has(channel)) { this.drawBanner(); return; }
        if (screens.showing || this.gate || this.reconnecting) this.unshown.add(channel);
        else void this.offer(channel);
    }

    /** Show why `channel` stopped and offer to reconnect it. `later`: not
     *  at once, so the session may be back by now. */
    private async offer(channel: Channel, later = false): Promise<void> {
        const ended = later && this.current && channel.ended?.reason === 'signed-out' ? null : channel.ended;
        this.unshown.delete(channel);
        this.screens!.banner(null);
        const back = await this.reconnectScreen(channel.host, ended).then(() => true, () => false);
        if (this.destroyed) return;
        if (!back) {
            // Not now: a reminder that leaves the page usable, also for what
            // stopped meanwhile, instead of one more card.
            for (const c of [channel, ...this.unshown]) this.declined.add(c);
            this.unshown.clear();
        }
        this.drawBanner();
    }

    /** The banner for the channels declined and still stopped, or none. */
    private drawBanner(): void {
        for (const c of this.declined) if (!stopped(c)) this.declined.delete(c);
        const [channel] = this.declined;
        if (!channel || this.reconnecting) { this.screens?.banner(null); return; }
        this.screens?.banner(this.w('banner-approval'), {
            key: 'banner-approve',
            label: this.w('banner-approve'),
            run: () => { if (!this.reconnecting) void this.offer(channel, true); },
        });
    }

    /** A screen or the gate closed. Once nothing takes its place, show what
     *  could not be shown meanwhile. */
    private lookAgain(): void {
        setTimeout(() => {
            if (this.destroyed || !this.screens || this.screens.showing || this.gate) return;
            // A card that another screen replaced can no longer be answered.
            for (const cancel of [...this.unanswered]) cancel();
            if (this.reconnecting) return;
            for (const channel of this.unshown) {
                this.unshown.delete(channel);
                if (stopped(channel)) { void this.offer(channel, true); return; }
            }
        }, 0);
    }

    /** The SDK's own reconnect: the card for why the channel stopped, then the gate or the wallet. */
    private async reconnectScreen(host: string, ended: ChannelEnd | null, signInContainer?: HTMLElement): Promise<AppChannel> {
        this.reconnecting++;
        try {
            return await this.reconnectWithCard(host, ended, signInContainer);
        } finally {
            this.reconnecting--;
            this.lookAgain();
        }
    }

    private async reconnectWithCard(host: string, ended: ChannelEnd | null, signInContainer?: HTMLElement): Promise<AppChannel> {
        const screens = this.screens!;
        if (ended?.needs === 'sign-in' || !this.current) {
            const id = ended?.reason === 'signed-in-again' ? 'signed-in-again' : 'signed-out';
            await new Promise<void>((resolve, reject) => {
                const cancel = (): void => {
                    this.unanswered.delete(cancel);
                    screens.hide();
                    reject(new ConnectError('cancelled', 'Reconnect closed'));
                };
                this.unanswered.add(cancel);
                screens.show({
                    ...this.copy(id),
                    actions: [{ key: id === 'signed-out' ? 'sign-in' : 'reconnect', label: this.w(id === 'signed-out' ? 'sign-in' : 'reconnect'), wallet: true, run: () => { this.unanswered.delete(cancel); screens.hide(); resolve(); } }],
                    links: [{ key: 'not-now', label: this.w('not-now'), run: cancel }],
                }, cancel);
            });
        }
        // reconnect() runs the gate when the session ended, then app(), whose
        // screens ask the wallet only after the person's tap.
        return this.reconnect(host, signInContainer ? { container: signInContainer } : undefined);
    }

    /** The sign-in frame failed to load: say so, and try again by itself. */
    private loadFailed(err: unknown): void {
        const screens = this.screens;
        if (!screens || this.destroyed) return;
        if (err instanceof SdkVersionError) {
            screens.show({
                ...this.copy('update-needed'),
                actions: [{ key: 'reload', label: this.w('reload'), run: () => location.reload() }],
            });
            return;
        }
        const msg = err instanceof Error ? err.message : String(err);
        if (!/did not load/.test(msg)) return;
        const wait = UNREACHABLE_WAITS_MS[Math.min(this.loadTries++, UNREACHABLE_WAITS_MS.length - 1)];
        const until = Date.now() + wait;
        let ticker: ReturnType<typeof setInterval> | null = null;
        const again = (): void => {
            if (ticker) clearInterval(ticker);
            ticker = null;
            if (!this.destroyed) void this.load().catch(() => undefined);
        };
        const draw = (): void => {
            if (Date.now() >= until) { again(); return; }
            screens.show({
                ...this.copy('signin-unavailable', { time: clock(until - Date.now()) }),
                actions: [{ key: 'try-now', label: this.w('try-now'), run: again }],
            });
        };
        draw();
        ticker = setInterval(draw, 1_000);
    }

    private async resume(host: string, opts: { spend: boolean; waitMs: number }): Promise<{ error?: string; reason?: string; required: boolean; sealedHeaders: boolean }> {
        const required = !!this.channels.get(host)?.requireSealedHeaders;
        const r = await this.frame.call(
            {
                type: 'privasys:session:resume',
                clientId: this.config.clientId,
                host,
                ...(required ? { requireSealedHeaders: true } : {}),
                ...(opts.spend ? { spend: true } : {}),
                ...(opts.waitMs ? { waitMs: opts.waitMs } : {}),
            },
            'privasys:session:resume:response',
            opts.waitMs + 60_000,
        );
        return {
            ...(typeof r.error === 'string' ? { error: r.error } : {}),
            ...(typeof r.reason === 'string' ? { reason: r.reason } : {}),
            required,
            sealedHeaders: r.sealedHeaders === true,
        };
    }
}

/** Live AuthFrame instances per identity provider and client; see the constructor. */
const liveFrames = new Map<string, number>();

/** A language as a page names it: a BCP-47 tag, at most 35 characters. */
function checkLocale(locale: unknown): void {
    if (typeof locale !== 'string' || !/^[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8})*$/.test(locale) || locale.length > 35) {
        throw new Error('AuthFrame: locale is a BCP-47 language tag, such as "fr" or "de-AT"');
    }
}

/** Whether a channel stopped, and the person can bring it back. */
function stopped(channel: Channel): boolean {
    return channel.state === 'signed-out' && !!channel.ended && channel.ended.needs !== 'none';
}

/** Why a channel stopped, from the frame's report of a sealed session's status. */
function channelEnd(status: unknown, reason: unknown): ChannelEnd | undefined {
    const why = typeof reason === 'string' && reason ? reason : undefined;
    if (status === 'reapproval-required') return { needs: 'approval', reason: why ?? 'approval-required' };
    if (status === 'headers-not-sealed') return { needs: 'none', reason: 'headers-not-sealed' };
    if (status === 'signed-out') return { needs: 'sign-in', reason: why ?? 'signed-out' };
    return undefined;
}

/** A failed session check counts as signed out, except a version mismatch,
 *  which the page must hear: nothing works until the SDK is updated. */
function keepVersionErrors(err: unknown): null {
    if (err instanceof SdkVersionError) throw err;
    return null;
}
