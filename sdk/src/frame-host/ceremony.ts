// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The OIDC sign-in: authorize, the gate, step-up, social popups, the
 * code exchange, and storing the session.
 */

import { FRAME_SIZE_MESSAGE } from '../frame-size';
import { sanitiseChoice, type GateState } from '../gate-headless';
import { sanitiseDisplayNames, sanitiseIcons, sanitiseOwn, sanitiseProviders, selectProviders, type OwnRegistration } from '../providers';
import { RP_ID, type SessionKey } from '../session';
import { sanitiseTheme } from '../theme';
import type { AuthSession } from '../types';
import { AuthUI, type AuthUIConfig, type SignInResult } from '../ui';
import { DEVICE_POPUP_URL, deviceLabels, shown, askDevicePopup, holdDevicePopup, browserEntryAsked, type HeldPopup } from './device-popup';
import { postToken, postWithProof } from './frame-key';
import { type DeviceRequest, type SigninRequest, deviceGate, lookupDeviceRequest, lookupSigninRequest, operationGate, sanitiseOperation, sanitiseSigninRequest, signinAllowed, waitAuthenticated } from './idp-approvals';
import { sessions, sessionForPage } from './page-scope';
import { beginPageApproval, collectApprovalToken, sanitiseApprovalRequest } from './page-approvals';
import { servedPageOrigin } from './served-page';
import type { MessageContext } from './router';
import { forSiteStorage, isBrowserHandle, isReachHandle, isRelayToken } from '../reach-handle';
import { relayOf } from '../default-relay';
import { t } from '../i18n/full';
import { useLocale } from '../i18n/load';
import { popupFailure } from './popup-failure';
import { sanitisePitch, sanitiseApp, sanitiseLinkNonce, sanitiseDeviceUserCode, sanitiseAudience, sanitiseMethods, sanitisePresentation, sanitiseSpend } from './sanitise';
import { releaseProviderSignIn } from './provider-release';
import { revokeRefreshToken } from './renewal';
import { SAME_DEVICE_VOUCHER_WINDOW_MS, CEREMONY_VOUCHER_WINDOW_MS, generateSdkKeyPair, sanitiseHost } from './sealed-bridge';
import { b64urlJson, keptApprovalToken, tokenSaysWallet, isTokenExpired } from './tokens';

let activeUI: AuthUI | null = null;

/** Draw the open gate again in the language now in use. */
export function relocaliseGate(): void {
    activeUI?.relocalise();
}

/**
 * How long the step-up approve gate waits for the holder to act on the
 * pushed attribute approval before falling back to the full ceremony.
 * Deliberately well inside the authorize session's 5-minute window so the
 * fallback ceremony still has time to complete on the same session.
 */
export const STEP_UP_APPROVAL_WINDOW_MS = 90_000;

// ── OIDC PKCE helpers ───────────────────────────────────────────────────

export async function generatePKCE(): Promise<{ codeVerifier: string; codeChallenge: string }> {
    const buf = new Uint8Array(32);
    crypto.getRandomValues(buf);
    const codeVerifier = Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier));
    const codeChallenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
    return { codeVerifier, codeChallenge };
}

/** Poll the IdP session status until auth code is available or timeout. */
export async function pollSessionStatus(pollUrl: string, timeoutMs = 120_000): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const resp = await fetch(pollUrl);
        if (!resp.ok) throw new Error(`poll failed: ${resp.status}`);
        const data = await resp.json();
        if (data.authenticated && data.redirect_uri) {
            const url = new URL(data.redirect_uri, globalThis.location.origin);
            const code = url.searchParams.get('code');
            if (code) return code;
        }
        await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error('OIDC session timed out');
}

/** Complete an OIDC session directly (after relay/social auth) and get the auth code. */
export async function completeSession(
    idpBase: string,
    sessionId: string,
    attributes?: Record<string, string>,
): Promise<string> {
    const resp = await fetch(`${idpBase}/session/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            session_id: sessionId,
            user_id: attributes?.sub || '',
            attributes: attributes || {},
        }),
    });
    if (!resp.ok) {
        const body = await resp.json().catch(() => ({ error: resp.statusText }));
        throw new Error(body.error_description || body.error || `Session complete failed: ${resp.status}`);
    }
    const data = await resp.json();
    if (!data.code) throw new Error('No authorization code returned');
    return data.code;
}

/** Exchange an authorization code for tokens via the IdP /token endpoint. */
export async function exchangeCode(
    idpBase: string,
    code: string,
    clientId: string,
    codeVerifier: string,
): Promise<{ access_token: string; id_token?: string; refresh_token?: string; expires_in: number }> {
    const resp = await postToken(`${idpBase}/token`, {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        code_verifier: codeVerifier,
    });
    if (!resp.ok) {
        const body = await resp.json().catch(() => ({ error: resp.statusText }));
        throw new Error(body.error_description || body.error || `Token exchange failed: ${resp.status}`);
    }
    return resp.json();
}

// contentHeightReporter posts the rendered UI's height to the parent page,
// at most once per animation frame, so an inline embed can size its iframe
// to the content (frame-size.ts).
export function contentHeightReporter(parentOrigin: string): (px: number) => void {
    let pending: number | null = null;
    return (px: number): void => {
        pending = px;
        const flush = (): void => {
            if (pending === null) return;
            const height = pending;
            pending = null;
            window.parent.postMessage({ type: FRAME_SIZE_MESSAGE, height }, parentOrigin);
        };
        if (typeof requestAnimationFrame === 'function') requestAnimationFrame(flush);
        else flush();
    };
}

// How a device sign-in or an operation approval can end without approval,
// with the gate staying on that outcome (AuthUI rejects with these codes).
export const GATE_OUTCOMES = ['declined', 'decline-failed', 'approval-failed'] as const;
export const isGateOutcome = (code: string): code is typeof GATE_OUTCOMES[number] =>
    (GATE_OUTCOMES as readonly string[]).includes(code);
export const gateOutcomeResult = (code: string) =>
    ({ approved: false, outcome: code, sessionToken: '', method: 'wallet', sessionId: '' });

/**
 * The page asks for the gate: a sign-in, a link, or one of the identity
 * provider's approvals. Runs it in this frame and posts how it ended.
 */
export async function onInit({ e, data, pageScope }: MessageContext): Promise<void> {
    const config: Omit<AuthUIConfig, 'sessionRelay'> & {
        clientId?: string;
        scope?: string | string[];
        /** Enclave hosts the wallet approves within this sign-in; sanitised below. */
        apps?: unknown;
        spend?: { cap?: number };
        caps?: string[];
        billingGrant?: string;
        attributes?: readonly string[];
        /** Adopter theme and footer choice; sanitised below. */
        theme?: unknown;
        legal?: unknown;
        /** The audience of the first access token; sanitised below. */
        audience?: unknown;
        /** Adopter preference for the social providers; sanitised below. */
        providers?: unknown;
        /** The page draws its own gate; sanitised below. */
        headless?: unknown;
        /** Link a Privasys ID to a person signed in another way; sanitised below. */
        link?: unknown;
        /** Approve a sign-in another device started; sanitised below. */
        deviceRequest?: unknown;
        /** Sign in, then approve a sign-in another device started with it; sanitised below. */
        deviceSignIn?: unknown;
        /** Approve an operation someone started; sanitised below. */
        operationApproval?: unknown;
        /** An approval the page asks for (AuthFrame.approve); sanitised below. */
        appApproval?: unknown;
        /** Run a sign-in the hosted page /signin opened; sanitised below. */
        signinRequest?: unknown;
        /** The page's language, a tag; resolved against the list below. */
        locale?: unknown;
    } = data.config;
    // The relay the gate will use, so a wallet that signs in is remembered
    // on a page that names no relay too.
    config.brokerUrl = relayOf(config);
    const parentOrigin = e.origin;
    // The popup a press on "Trust this device" opened, waiting to be told
    // what to store (browser-entry below), and the phone's name for it.
    let held: HeldPopup | null = null;
    let heldLabel: string | undefined;
    // The phone tokens the list every site shares gave in this ceremony.
    const fromSharedList = new Set<string>();
    // The page names a language, never words: the gate's words are this
    // frame's own, in English unless a pinned pack loads.
    const requestedLocale = config.locale;
    delete config.locale;
    await useLocale(requestedLocale);
    // What a sign-in that hands the page no session never takes.
    const signInOnly = (): void => {
        delete config.apps;
        delete config.spend;
        delete config.billingGrant;
        delete config.attributes;
        delete config.audience;
    };
    // A link is a Privasys ID sign-in whose only result is an ID token
    // for the page's server: who the person is under this client, proven
    // for the page's own nonce. Nothing of the page's existing session is
    // read or replaced, and nothing but the wallet can answer it.
    if (config.link !== undefined && !sanitiseLinkNonce(config.link)) {
        window.parent.postMessage({ type: 'privasys:error', error: 'link needs a nonce of 16 to 256 URL-safe characters' }, parentOrigin);
        return;
    }
    const linkNonce = sanitiseLinkNonce(config.link);
    if (linkNonce) {
        config.methods = ['wallet'];
        config.scope = 'openid';
        signInOnly();
    }
    // Only the identity provider's approvals below keep the gate open on
    // their outcome; a page cannot ask for it.
    delete config.finalScreen;
    delete config.decline;
    // The approvals below run only on the identity provider's own pages: the
    // code is the capability, and a foreign page must not be able to walk a
    // visitor through approving someone else's device.
    // Keep it so: every sign-in the frame confirms is one it started itself, or
    // one an identity provider page named.
    const idpPage = parentOrigin === globalThis.location.origin;
    // A device request: the ceremony runs on the request the other device
    // created, for the app that asked, so the holder sees that app's
    // consent and the device gets what it asked for.
    let device: DeviceRequest | null = null;
    if (config.deviceRequest !== undefined) {
        const userCode = sanitiseDeviceUserCode(config.deviceRequest);
        if (!userCode || linkNonce || !idpPage) {
            window.parent.postMessage({ type: 'privasys:error', error: 'a device request cannot be approved from this page' }, parentOrigin);
            return;
        }
        try {
            device = await lookupDeviceRequest(globalThis.location.origin, userCode);
        } catch (err) {
            window.parent.postMessage({ type: 'privasys:error', error: err instanceof Error ? err.message : 'This code is invalid or has expired' }, parentOrigin);
            return;
        }
        config.methods = ['wallet'];
        Object.assign(config, deviceGate(userCode));
        config.clientId = device.clientId;
        config.appName = device.appName;
        config.rpId = device.rpId;
        if (device.brokerUrl) config.brokerUrl = device.brokerUrl;
        signInOnly();
    }
    // A device sign-in: the person signs in to the identity provider (any
    // method), and that sign-in approves the request. The token stays here.
    let deviceSignIn: string | null = null;
    if (config.deviceSignIn !== undefined) {
        deviceSignIn = sanitiseDeviceUserCode(config.deviceSignIn) ?? null;
        if (!deviceSignIn || linkNonce || device || !idpPage) {
            window.parent.postMessage({ type: 'privasys:error', error: 'a device request cannot be approved from this page' }, parentOrigin);
            return;
        }
        signInOnly();
    }
    // A sign-in the identity provider's hosted page opened (/signin): the
    // ceremony runs on that session, and only when this frame and the page
    // embedding it are both https://privasys.id. Everything shown comes
    // from the identity provider (the app's registered name and the host
    // the sign-in returns to), never from the page. The code goes to the
    // page, which reads it with its own cookie; this frame gets none.
    let signin: SigninRequest | null = null;
    if (config.signinRequest !== undefined) {
        const signinSession = sanitiseSigninRequest(config.signinRequest);
        if (!signinSession || linkNonce || device || deviceSignIn || !signinAllowed(parentOrigin, globalThis.location.origin)) {
            window.parent.postMessage({ type: 'privasys:error', error: 'this sign-in cannot run on this page' }, parentOrigin);
            return;
        }
        try {
            signin = await lookupSigninRequest(globalThis.location.origin, signinSession);
        } catch (err) {
            window.parent.postMessage({ type: 'privasys:error', error: err instanceof Error ? err.message : 'This sign-in is not known here, or it is over' }, parentOrigin);
            return;
        }
        config.methods = ['wallet', 'passkey'];
        config.clientId = signin.clientId;
        config.appName = signin.appName;
        if (signin.brokerUrl) config.brokerUrl = signin.brokerUrl;
        config.pitch = {
            title: t('usage.title'),
            description: t('usage.description', { app: signin.appName, host: signin.returnHost }),
        };
        delete config.app;
        delete config.providers;
        signInOnly();
    }
    // Every sign-in is for a client; only an operation approval, which
    // signs nobody in, has none.
    if (config.operationApproval === undefined && (typeof config.clientId !== 'string' || !config.clientId)) {
        window.parent.postMessage({ type: 'privasys:error', error: 'clientId is required' }, parentOrigin);
        return;
    }
    // A page gets its own platform's tokens and never another platform's.
    // Without the platform list there is no telling which is which, so
    // there is no sign-in.
    if (!pageScope) {
        window.parent.postMessage({ type: 'privasys:error', error: 'Sign-in is unavailable right now. Try again in a moment.' }, parentOrigin);
        return;
    }
    if (!device && !linkNonce && !deviceSignIn && !signin) {
        const asked = sanitiseAudience(config.audience);
        if (asked && pageScope.platforms.includes(asked) && asked !== pageScope.platform) {
            window.parent.postMessage({ type: 'privasys:error', error: `audience ${asked} is not for a page on this platform` }, parentOrigin);
            return;
        }
        if (!asked && pageScope.platform !== pageScope.defaultPlatform) config.audience = pageScope.platform;
    }
    // The inline frame reports its content height so the embedding page
    // can size the iframe to it (frame-size.ts); throttled to a frame.
    const onContentHeight = contentHeightReporter(parentOrigin);

    // Wallet handoff via the parent page (mobile), for a client that
    // declared it handles `privasys:navigate`.
    const parentCaps = Array.isArray(config.caps) ? config.caps : [];
    const onNavigate = parentCaps.includes('parent-navigate')
        ? (url: string): void => {
            window.parent.postMessage({ type: 'privasys:navigate', url }, parentOrigin);
        }
        : undefined;
    // Headless: the page renders the gate itself from the options this
    // frame reports, and follows the flow through state reports. Only
    // a client that declared the capability gets the messages.
    const headless = config.headless === true && parentCaps.includes('headless');
    const onGateState = headless
        ? (s: GateState): void => {
            window.parent.postMessage({ type: 'privasys:gate:state', ...s }, parentOrigin);
        }
        : undefined;

    // Tear down any previous UI.
    if (activeUI) {
        activeUI.destroy();
        activeUI = null;
    }

    // Adopter-supplied UI config, strictly sanitised (rendered in this
    // trusted origin). Used by every AuthUI constructed below.
    const presentation = sanitisePresentation(config.presentation);
    const pitch = sanitisePitch(config.pitch);
    const app = sanitiseApp(config.app);
    const theme = sanitiseTheme(config.theme);
    const legal = config.legal === false ? false : undefined;
    // The adopter's explicit choice of methods; when absent, the
    // OIDC path below additionally filters methods by ATTRIBUTE
    // capability (a method that cannot deliver what the app marked
    // as essential is hidden). Signing in without the wallet is a
    // supported, deliberately degraded mode (no attestation
    // verification) — never blanket-blocked.
    const methods = sanitiseMethods(config.methods);
    // The adopter's preferred external identity providers, applied to
    // the list the IdP publishes once it has been fetched below.
    const providers = sanitiseProviders(config.providers);

    // An approval this page asks for, on a key of an app its client stands
    // for: begun here with the session's own token, naming the page as pinned,
    // and held to it by the identity provider. Wallet sessions only.
    if (config.appApproval !== undefined) {
        const request = sanitiseApprovalRequest((config.appApproval as { request?: unknown } | null)?.request);
        const page = servedPageOrigin();
        const key: SessionKey = { platform: pageScope.platform, rpId: RP_ID, clientId: config.clientId! };
        const session = page === parentOrigin ? await sessionForPage(key, parentOrigin) : undefined;
        const fail = (error: string): void => { window.parent.postMessage({ type: 'privasys:error', error }, parentOrigin); };
        if (!request || linkNonce || device || deviceSignIn || signin || config.operationApproval !== undefined) {
            fail('this approval cannot be asked for here');
            return;
        }
        if (!session?.token || !session.wallet || !tokenSaysWallet(session.token)) {
            fail('an approval needs a session signed in with the Privasys Wallet');
            return;
        }
        let begun;
        try {
            begun = await beginPageApproval(session.token, parentOrigin, request);
        } catch (err) {
            fail(err instanceof Error ? err.message : 'the approval could not be asked for');
            return;
        }
        const approvalUI = new AuthUI({
            onContentHeight,
            appName: config.appName,
            rpId: RP_ID,
            presentation,
            app,
            pitch,
            theme,
            legal,
            onNavigate,
            ...operationGate(begun.operation, parentOrigin),
        });
        activeUI = approvalUI;
        try {
            await approvalUI.signIn();
            const approvalToken = await collectApprovalToken(session.token, begun.vaultOp);
            window.parent.postMessage(
                { type: 'privasys:result', result: { approved: true, sessionToken: '', method: 'wallet', sessionId: '', approvalToken } },
                parentOrigin,
            );
        } catch (err) {
            const msg = err instanceof Error ? err.message : '';
            if (isGateOutcome(msg)) {
                window.parent.postMessage({ type: 'privasys:result', result: gateOutcomeResult(msg) }, parentOrigin);
            } else if (msg === 'Authentication cancelled' || msg === 'AuthUI destroyed') {
                window.parent.postMessage({ type: 'privasys:cancel' }, parentOrigin);
            } else {
                fail(msg || 'The approval was not completed');
            }
        } finally {
            if (activeUI === approvalUI) activeUI = null;
        }
        return;
    }
    // An operation someone started elsewhere, to approve, on the identity
    // provider's own pages only.
    if (config.operationApproval !== undefined) {
        const operation = sanitiseOperation(config.operationApproval);
        if (!operation || linkNonce || device || deviceSignIn || signin || !idpPage) {
            window.parent.postMessage({ type: 'privasys:error', error: 'this approval cannot be shown on this page' }, parentOrigin);
            return;
        }
        const operationUI = new AuthUI({
            onContentHeight,
            appName: config.appName,
            rpId: RP_ID,
            presentation,
            app,
            pitch,
            theme,
            legal,
            onNavigate,
            ...operationGate(operation, parentOrigin),
        });
        activeUI = operationUI;
        try {
            await operationUI.signIn();
            window.parent.postMessage(
                { type: 'privasys:result', result: { approved: true, sessionToken: '', method: 'wallet', sessionId: '' } },
                parentOrigin,
            );
        } catch (err) {
            const msg = err instanceof Error ? err.message : '';
            if (isGateOutcome(msg)) {
                // The gate shows how it ended and stays on it.
                window.parent.postMessage({ type: 'privasys:result', result: gateOutcomeResult(msg) }, parentOrigin);
            } else if (msg === 'Authentication cancelled' || msg === 'AuthUI destroyed') {
                window.parent.postMessage({ type: 'privasys:cancel' }, parentOrigin);
            } else {
                window.parent.postMessage({ type: 'privasys:error', error: msg || 'The approval was not completed' }, parentOrigin);
            }
        } finally {
            if (activeUI === operationUI) activeUI = null;
        }
        return;
    }
    // The session this sign-in is for. A device request keeps the rpId its
    // request was made for; every other sign-in is for the one relying party.
    const rpId = device ? config.rpId! : RP_ID;
    config.rpId = rpId;
    const initKey: SessionKey = { platform: pageScope.platform, rpId, clientId: config.clientId! };

    // Enclave hosts the wallet approves within this sign-in: it attests each
    // one and stores an approval (a voucher) per host, from which the page's
    // persistent frame establishes the sealed sessions. The key pair only
    // lets the wallet complete the first host's bootstrap and is discarded.
    const apps = (Array.isArray(config.apps) ? config.apps : [])
        .map(sanitiseHost)
        .filter((h, i, all): h is string => !!h && all.indexOf(h) === i)
        .slice(0, 16);
    let sessionRelayUI: AuthUIConfig['sessionRelay'] | undefined;
    if (apps.length) {
        const { sdkPubB64 } = await generateSdkKeyPair();
        sessionRelayUI = {
            sdkPub: sdkPubB64,
            appHost: apps[0],
            ...(apps.length > 1 ? { extraAppHosts: apps.slice(1) } : {}),
            // Spend consent rides the attested sign-in: the wallet knows
            // the app's attested identity only on this path.
            ...(config.spend ? { spend: sanitiseSpend(config.spend) } : {}),
        };
    }

    // IdP base URL (same origin as this iframe).
    const idpBase = globalThis.location.origin;
    const clientId = config.clientId!;

    // Create an OIDC session, authenticate, exchange the code for tokens.
    try {
        // 1. Generate PKCE code_verifier + code_challenge.
        const { codeVerifier, codeChallenge } = await generatePKCE();

        // 2. Create OIDC session via JSON authorize.
        const authorizeUrl = new URL('/authorize', idpBase);
        authorizeUrl.searchParams.set('client_id', clientId);
        authorizeUrl.searchParams.set('response_type', 'code');
        authorizeUrl.searchParams.set('code_challenge', codeChallenge);
        authorizeUrl.searchParams.set('code_challenge_method', 'S256');
        const scopeStr = Array.isArray(config.scope) ? config.scope.join(' ') : (config.scope || 'openid offline_access');
        // The first token is the only one the identity provider can
        // put the person's profile in (it keeps none to renew from),
        // so a page that needs an audience token asks for it here
        // rather than minting one by refresh after the sign-in.
        const audience = sanitiseAudience(config.audience);
        authorizeUrl.searchParams.set('scope', audience ? `audience:${audience} ${scopeStr}` : scopeStr);
        authorizeUrl.searchParams.set('response_mode', 'json');
        // The page this frame is in, as the browser reported it: the
        // result of this sign-in goes to that page, so the identity
        // provider checks the client registered it.
        authorizeUrl.searchParams.set('parent_origin', parentOrigin);
        if (linkNonce) authorizeUrl.searchParams.set('nonce', linkNonce);
        // A billing grant redirects the cost of any paid attribute
        // disclosure from this app's owner to the user who issued the
        // grant, so the person requiring the proof pays for it. Opaque
        // here: its issuer owns its scope, ceiling and single use.
        if (config.billingGrant) {
            authorizeUrl.searchParams.set('billing_grant', config.billingGrant);
        }
        // Attributes named one by one, alongside the scope. A scope is a
        // coarse bundle and cannot reach a government-backed `_id` key at
        // all, so for those this is the request.
        if (config.attributes?.length) {
            authorizeUrl.searchParams.set('attributes', config.attributes.join(' '));
        }
        // An existing session identifies the holder without a scan, so
        // the IdP can push the DELTA of a widened request to their
        // wallet for one-tap approval instead of forcing a full QR
        // ceremony. The hint only says who to push to — it authorises
        // nothing; everything the holder grants still flows through
        // the wallet's own verification. Withheld when the sign-in
        // approves enclave hosts: that needs the full wallet ceremony.
        const priorSession = sessions.get(initKey);
        const stepUpEligible = !linkNonce && !device && !deviceSignIn && !signin && !!(priorSession?.token
            && priorSession.clientId === clientId
            && !isTokenExpired(priorSession.token)
            && !apps.length);
        if (stepUpEligible) {
            authorizeUrl.searchParams.set('session_hint', priorSession!.token);
        }
        const authorize = async () => {
            const authResp = await fetch(authorizeUrl.toString(), {
                headers: { Accept: 'application/json' },
            });
            if (!authResp.ok) {
                const body = await authResp.json().catch(() => ({ error: authResp.statusText }));
                const err = new Error(body.error_description || body.error || `Authorize failed: ${authResp.status}`);
                // Preserve the OAuth error code (e.g. `insufficient_credits`
                // on 402) so the parent can raise a typed error.
                (err as Error & { code?: string }).code = body.error;
                throw err;
            }
            return authResp.json();
        };
        // A device request already has its session at the identity
        // provider: the ceremony runs on that one, and no new request
        // is made.
        const authData = signin
            ? {
                session_id: signin.sessionId,
                poll_url: signin.pollUrl,
                qr_payload: signin.qrPayload,
                requested_attributes: undefined,
            }
            : device
            ? {
                session_id: device.sessionId,
                poll_url: `${idpBase}/session/status?session_id=${encodeURIComponent(device.sessionId)}`,
                qr_payload: device.qrPayload,
                requested_attributes: device.requestedAttributes,
            }
            : await authorize();
        // The name privasys.id registered for the client, shown in place of
        // the page's appName, which stays a hint at most: a page can name
        // itself anything, the registration it cannot.
        const registeredName = typeof authData.client_name === 'string' && authData.client_name.trim()
            ? authData.client_name.trim().slice(0, 60)
            : undefined;
        const shownApp = registeredName ? { ...(app ?? {}), displayName: registeredName } : app;
        // The IdP keeps from the wallet any attribute the client's
        // registration does not allow. Signing in anyway would hand
        // the page a token without what it asked for, and the holder
        // an approval that showed less than the page expects, so the
        // sign-in fails and names the keys.
        const dropped: unknown = authData.dropped_attributes;
        if (Array.isArray(dropped) && dropped.length > 0) {
            const err = new Error(
                `This app may not ask for ${dropped.join(', ')}: its registration does not allow ${dropped.length === 1 ? 'it' : 'them'}`,
            );
            (err as Error & { code?: string; dropped?: string[] }).code = 'attributes_not_allowed';
            (err as Error & { code?: string; dropped?: string[] }).dropped = dropped.map(String);
            throw err;
        }
        const oidcSessionId: string = authData.session_id;
        const pollUrl: string = authData.poll_url;
        const requestedAttributes: string[] | undefined = authData.requested_attributes;

        // The authorize response embeds the full wallet payload —
        // including per-attribute assurance requirements and any
        // paid-disclosure vouchers minted for gov attributes — in
        // the universal-link's `p=` parameter. Decode it and thread
        // those fields into the AuthUI so the relay descriptor / push
        // carries them; without them the wallet treats every attr as
        // 'any' assurance and gov disclosure never happens on the
        // iframe path.
        let attributeRequirements: AuthUIConfig['attributeRequirements'];
        let disclosureVouchers: AuthUIConfig['disclosureVouchers'];
        try {
            const decoded = b64urlJson(new URL(authData.qr_payload).searchParams.get('p') ?? '');
            attributeRequirements = decoded?.attributeRequirements as AuthUIConfig['attributeRequirements'];
            disclosureVouchers = decoded?.disclosureVouchers as AuthUIConfig['disclosureVouchers'];
        } catch { /* no wallet payload to thread */ }

        // Step-up push: the IdP resolved the session hint, found this
        // request WIDER than what that session's holder last granted,
        // and pushed the delta to their wallet. Render the one-tap
        // approve gate and poll for completion. "Sign in another way"
        // or an unanswered push falls back to the full ceremony below
        // on the SAME authorize session — the unused push approval is
        // single-use, session-bound, and dies with the session.
        let code: string | null = null;
        let uiResult: SignInResult | null = null;
        const deviceTrusted = !!sessions.getDeviceHint();
        const stepUp = (stepUpEligible ? authData.step_up : null) as
            { pushed?: boolean; added?: string[] } | null | undefined;
        if (stepUp?.pushed) {
            const appLabel = registeredName ?? (config.appName || rpId)
                .replace(/[-_]/g, ' ')
                .replace(/\b\w/g, (c) => c.toUpperCase());
            const approveUI = new AuthUI({
                onContentHeight,
                appName: config.appName,
                rpId,
                presentation,
                app: shownApp,
                pitch,
                theme,
                legal,
                headless,
                onGateState,
                approveFlow: {
                    appLabel,
                    reason: 'attributes-widened',
                    added: Array.isArray(stepUp.added) ? stepUp.added.map(String) : [],
                    run: async () => {
                        try {
                            code = await pollSessionStatus(pollUrl, STEP_UP_APPROVAL_WINDOW_MS);
                        } catch {
                            // Push not acted on in time (notifications
                            // off, phone out of reach) — fall back to
                            // the ceremony while the authorize session
                            // still has most of its window left.
                            throw new Error('approve-fallback');
                        }
                    },
                },
            });
            activeUI = approveUI;
            try {
                await approveUI.signIn();
            } catch (err) {
                const msg = err instanceof Error ? err.message : '';
                if (msg === 'Authentication cancelled' || msg === 'AuthUI destroyed') {
                    window.parent.postMessage({ type: 'privasys:cancel' }, parentOrigin);
                    return;
                }
                code = null; // 'approve-fallback' → full ceremony below
            } finally {
                if (activeUI === approveUI) activeUI = null;
            }
        }

        if (code === null) {
        // Attribute-capability filtering (only when the adopter did
        // not choose methods explicitly): hide methods that cannot
        // deliver what the app marked as ESSENTIAL.
        //   - Passkey provides no attributes at all — hidden when
        //     anything is essential (e.g. a share link requiring a
        //     verified email).
        //   - Social can deliver provider-verified standard
        //     attributes (email, name) but not gov-assurance
        //     disclosures — hidden only when an essential attribute
        //     needs 'gov' (wallet-only by design).
        //   - The wallet delivers everything.
        // With no essential attributes every method stays, including
        // the passkey-then-verify-profile flow further below.
        let effectiveMethods = methods;
        if (!effectiveMethods && attributeRequirements) {
            const essential = Object.values(attributeRequirements)
                .filter((r) => r?.essential);
            if (essential.some((r) => r.assurance === 'gov')) {
                effectiveMethods = ['wallet'];
            } else if (essential.length > 0) {
                effectiveMethods = ['wallet', 'social'];
            }
        }

        // 3. Fetch available social providers (skipped entirely when
        //    the effective methods exclude social sign-in).
        let socialProviders: string[] = [];
        let socialDisplayNames: Record<string, string> | undefined;
        let socialIcons: Record<string, string> | undefined;
        let socialOwn: OwnRegistration[] | undefined;
        if (!effectiveMethods || effectiveMethods.includes('social')) {
            try {
                // Named for the client, the identity provider lists only
                // the providers that client's users may sign in with.
                const provQuery = config.clientId ? `?client_id=${encodeURIComponent(config.clientId)}` : '';
                const provResp = await fetch(`${idpBase}/auth/social/providers${provQuery}`);
                if (provResp.ok) {
                    const provData = await provResp.json();
                    const published: string[] = provData.providers ?? [];
                    // A preference that matches nothing yields the published
                    // list (selectProviders): a gate with no button at all
                    // would strand the user. Say so, since this console is
                    // the frame's, not the adopter's.
                    socialProviders = selectProviders(published, providers);
                    socialDisplayNames = sanitiseDisplayNames(provData.display_names);
                    socialIcons = sanitiseIcons(provData.icons);
                    socialOwn = sanitiseOwn(provData.own);
                    if (providers && !providers.some((p) => published.includes(p))) {
                        console.warn(
                            '[privasys] none of the requested providers',
                            providers, 'is configured at the identity provider; offering', published,
                        );
                    }
                }
            } catch { /* social not available, that's fine */ }
        }

        // 4. Launch AuthUI with the OIDC session_id so QR/passkey link
        //    to the OIDC session; passkey calls go to the IdP's FIDO2 API.
        const pushToken = sessions.findPushToken(initKey);

        // Social auth handler: opens a popup to the IdP's social redirect,
        // then waits for the callback page to postMessage back.
        const openSocialPopup = (provider: string, own?: boolean): Promise<void> => {
            return new Promise<void>((resolve, reject) => {
                const w = 500, h = 650;
                const left = window.screenX + (window.innerWidth - w) / 2;
                const top = window.screenY + (window.innerHeight - h) / 2;
                // registration=own: the client's own registration, pressed as a button of its own.
                const popupUrl = `${idpBase}/auth/social?provider=${encodeURIComponent(provider)}&session_id=${encodeURIComponent(oidcSessionId)}${own ? '&registration=own' : ''}`;
                const popup = window.open(popupUrl, 'privasys-social', `width=${w},height=${h},left=${left},top=${top}`);

                if (!popup) {
                    reject(new Error(t('gate.popup-blocked')));
                    return;
                }

                const cleanup = () => {
                    window.removeEventListener('message', onMessage);
                    clearInterval(pollClosed);
                };

                const onMessage = (ev: MessageEvent) => {
                    if (ev.source !== popup) return;
                    if (ev.data?.type === 'privasys:social-complete') {
                        cleanup();
                        popup.close();
                        resolve();
                    } else if (ev.data?.type === 'privasys:social-error') {
                        cleanup();
                        popup.close();
                        reject(new Error(ev.data.error || t('gate.social-failed')));
                    }
                };

                window.addEventListener('message', onMessage);

                // Detect if user closes the popup manually.
                const pollClosed = setInterval(() => {
                    if (popup.closed) {
                        cleanup();
                        reject(new Error('Authentication cancelled'));
                    }
                }, 500);
            });
        };
        // Headless: a popup needs the click's activation, which the
        // page has and this frame does not, so the page opens it at
        // the address this frame names and reports how it ended.
        const popupViaParent = (provider: string, own?: boolean): Promise<void> => {
            return new Promise<void>((resolve, reject) => {
                const id = Math.random().toString(36).slice(2);
                const url = `${idpBase}/auth/social?provider=${encodeURIComponent(provider)}&session_id=${encodeURIComponent(oidcSessionId)}${own ? '&registration=own' : ''}`;
                const onMessage = (ev: MessageEvent) => {
                    if (ev.source !== window.parent || ev.origin !== parentOrigin) return;
                    if (ev.data?.type !== 'privasys:gate:popup-result' || ev.data.id !== id) return;
                    window.removeEventListener('message', onMessage);
                    if (ev.data.ok === true) resolve();
                    else reject(new Error(popupFailure(ev.data.error)));
                };
                window.addEventListener('message', onMessage);
                window.parent.postMessage({ type: 'privasys:gate:popup', id, url }, parentOrigin);
            });
        };
        const onSocialAuth = async (provider: string, own?: boolean): Promise<void> => {
            const stop = releaseProviderSignIn(idpBase, oidcSessionId);
            try {
                await (headless ? popupViaParent : openSocialPopup)(provider, own);
            } finally {
                stop();
            }
        };
        // The device popup: this frame opens it inside the click; a
        // headless page opens it for the frame, as it does a social one.
        const openDevicePopup = (): boolean | Promise<boolean> => {
            if (!headless) {
                const w = 420, h = 240;
                const left = window.screenX + (window.innerWidth - w) / 2;
                const top = window.screenY + (window.innerHeight - h) / 2;
                return !!window.open(DEVICE_POPUP_URL, 'privasys-device', `width=${w},height=${h},left=${left},top=${top}`);
            }
            return new Promise<boolean>((resolve) => {
                const id = Math.random().toString(36).slice(2);
                const onResult = (ev: MessageEvent) => {
                    if (ev.source !== window.parent || ev.origin !== parentOrigin) return;
                    if (ev.data?.type !== 'privasys:gate:popup-result' || ev.data.id !== id) return;
                    window.removeEventListener('message', onResult);
                    resolve(ev.data.ok === true);
                };
                window.addEventListener('message', onResult);
                window.parent.postMessage({ type: 'privasys:gate:popup', id, url: DEVICE_POPUP_URL }, parentOrigin);
            });
        };

        activeUI = new AuthUI({
            ...config,
            onContentHeight,
            sessionId: oidcSessionId,
            fido2Base: `${idpBase}/fido2`,
            pushToken,
            deviceTrusted,
            socialProviders,
            socialDisplayNames,
            socialIcons,
            socialOwn,
            onSocialAuth,
            devices: sessions.getDevices().map(shown),
            lookupDevice: async () => {
                const found = await askDevicePopup(openDevicePopup, { op: 'read' });
                for (const d of found) {
                    deviceLabels.set(d.pushToken, d.label);
                    fromSharedList.add(d.pushToken);
                }
                return found;
            },
            forgetDevice: async (token: string) => {
                sessions.forgetDevice(token);
                // A reach handle lives in this site's storage only; privasys.id
                // forgets it too.
                if (isReachHandle(token)) {
                    forgetHandles(idpBase, [token]);
                    return;
                }
                await askDevicePopup(openDevicePopup, { op: 'forget', pushToken: token });
            },
            rememberDevice: (_token: string, label?: string) => {
                // The list every site reads keeps a browser handle, which
                // privasys.id gives this frame only after it has redeemed the
                // sign-in's code. The click is now, so the popup opens now and
                // waits (settleBrowserEntry). A site's reach handle and a
                // phone's token are never stored there.
                held?.cancel();
                held = holdDevicePopup(openDevicePopup);
                heldLabel = label;
            },
            offerAllPhones: (token: string) =>
                isRelayToken(token) && fromSharedList.has(token) && !browserEntryAsked(),
            headless,
            onGateState,
            requestedAttributes,
            attributeRequirements,
            disclosureVouchers,
            sessionRelay: sessionRelayUI,
            // Same-device recovery: the AuthUI polls this while a
            // wallet flow is pending, so the ceremony completes
            // from IdP state when the broker relay died during the
            // app switch (page backgrounded → WS gone → the
            // wallet's relay message lands in the void).
            checkComplete: async () => {
                const r = await fetch(pollUrl, { cache: 'no-store' });
                if (!r.ok) return false;
                const d = await r.json().catch(() => null);
                return !!(d && d.authenticated);
            },
            // Sanitised copies override the raw postMessage values.
            presentation,
            app: shownApp,
            pitch,
            theme,
            legal,
            methods: effectiveMethods,
            onNavigate,
            approveFlow: undefined,
        });

        if (headless) {
            window.parent.postMessage({ type: 'privasys:gate', options: activeUI.gateOptions() }, parentOrigin);
        }
        uiResult = await activeUI.signIn();
        // A browser handle is not this site's to keep, whatever the gate returns.
        uiResult.pushToken = forSiteStorage(uiResult.pushToken);

        // 5. Get the auth code:
        //    - Passkey: the IdP's FIDO2 handler already marked the session
        //      complete, so poll for it.
        //    - Wallet (relay): call /session/complete to bridge.
        //    - Social: the popup callback already marked it complete, so
        //      call /session/complete to get the code (it's idempotent).
        if (signin) {
            // The identity provider marks the sign-in done when the passkey
            // or the wallet's assertion reaches it; the code waits there for
            // the page.
            await waitAuthenticated(pollUrl);
            code = '';
        } else if (device) {
            // The wallet answered over the relay: hand what it shared
            // to the identity provider, which completes the request.
            // A wallet that answered the identity provider directly
            // has completed it already.
            if (!uiResult.completedViaPoll) {
                await completeSession(idpBase, oidcSessionId, uiResult.attributes);
            }
            await waitAuthenticated(pollUrl);
            code = '';
        } else if (uiResult.method === 'passkey') {
            code = await pollSessionStatus(pollUrl);
        } else if (uiResult.completedViaPoll) {
            // Same-device wallet flow: the relay died during the app
            // switch, the ceremony completed via the IdP status
            // poll. The wallet already linked the FIDO2 assertion
            // and patched attributes onto the auth code server-side.
            code = await pollSessionStatus(pollUrl);
        } else {
            // Wallet: pass profile from relay. Social: auth code
            // already exists with profile (the popup callback created it).
            code = await completeSession(
                idpBase,
                oidcSessionId,
                uiResult.attributes,
            );
        }
        } // end full ceremony (skipped when the step-up push completed)

        // 5. Exchange code for JWT tokens.
        // A sign-in this frame does not redeem records no key of it, so it
        // gives no browser handle: the popup of a press closes with nothing.
        if (signin || device) {
            (held as HeldPopup | null)?.cancel();
            held = null;
        }
        // A hosted sign-in is done: the page reads its code with its own
        // cookie and goes to the app's callback. This frame redeems nothing.
        if (signin) {
            window.parent.postMessage(
                { type: 'privasys:result', result: { approved: true, sessionToken: '', method: uiResult?.method ?? 'wallet', sessionId: oidcSessionId } },
                parentOrigin,
            );
            return;
        }
        // A device request is approved now. Its tokens go to the device
        // that asked, which redeems them itself: this page gets none.
        if (device) {
            if (uiResult?.pushToken && config.brokerUrl && (uiResult.trustDevice || deviceTrusted)) {
                forgetHandles(idpBase, sessions.saveDeviceHint(uiResult.pushToken, config.brokerUrl,
                    uiResult.deviceLabel ?? deviceLabels.get(uiResult.pushToken)));
            }
            window.parent.postMessage(
                { type: 'privasys:result', result: { approved: true, sessionToken: '', method: 'wallet', sessionId: oidcSessionId } },
                parentOrigin,
            );
            return;
        }
        const tokens = await exchangeCode(idpBase, code, clientId, codeVerifier);
        // The frame's key is now recorded for this sign-in: what the person
        // pressed for can be asked for and stored.
        await settleBrowserEntry(idpBase, oidcSessionId, held, config.brokerUrl || '', heldLabel);
        held = null;
        const rememberWallet = (): void => {
            if (uiResult?.pushToken && config.brokerUrl && (uiResult.trustDevice || deviceTrusted)) {
                // The wallet's own name for the phone wins: it is current.
                forgetHandles(idpBase, sessions.saveDeviceHint(uiResult.pushToken, config.brokerUrl,
                    uiResult.deviceLabel ?? deviceLabels.get(uiResult.pushToken)));
            }
        };

        // A link ends here. The page gets the ID token and nothing
        // else: no session is kept, so the one the person already
        // has for this client stands, and the access token of the
        // linked identity never leaves this frame.
        if (linkNonce) {
            if (!tokens.id_token) throw new Error('The identity provider returned no ID token');
            rememberWallet();
            window.parent.postMessage(
                { type: 'privasys:result', result: { linked: true, idToken: tokens.id_token, method: 'wallet', sessionId: oidcSessionId } },
                parentOrigin,
            );
            return;
        }

        // A device sign-in ends here: the sign-in approves the device's
        // request, and its token never leaves this frame.
        if (deviceSignIn) {
            const resp = await fetch(`${idpBase}/device/approve`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokens.access_token}` },
                body: JSON.stringify({ user_code: deviceSignIn }),
            });
            if (!resp.ok) throw new Error('The request could not be approved');
            rememberWallet();
            window.parent.postMessage(
                { type: 'privasys:result', result: { approved: true, sessionToken: '', method: 'wallet', sessionId: oidcSessionId } },
                parentOrigin,
            );
            return;
        }

        // 6. Store the session. `requestedAttributes` and `scope` record
        // the raw request it was minted for, against which a later, wider
        // request is told apart. A step-up push completion has no ceremony
        // result: the wallet push binding and the method carry over from
        // the prior session.
        const viaWallet = tokenSaysWallet(tokens.access_token)
            || !!uiResult?.sessionRelay || !!uiResult?.completedViaPoll;
        const method: AuthSession['method'] = !uiResult
            ? (priorSession?.method ?? (viaWallet ? 'wallet' : 'passkey'))
            : uiResult.method;
        const session: AuthSession = {
            token: tokens.access_token,
            rpId,
            authenticatedAt: Date.now(),
            pushToken: uiResult?.pushToken ?? priorSession?.pushToken,
            ...keptApprovalToken(uiResult, priorSession, tokens.access_token),
            wallet: method === 'wallet',
            method,
            brokerUrl: config.brokerUrl || priorSession?.brokerUrl || '',
            refreshToken: tokens.refresh_token,
            clientId,
            requestedAttributes: [...(config.attributes ?? [])],
            scope: scopeStr,
        };
        // Read now: a renewal may have changed it since the sign-in began.
        const replaced = sessions.get(initKey)?.refreshToken;
        sessions.store(initKey, session);
        if (replaced !== session.refreshToken) revokeRefreshToken(initKey, replaced);
        if (session.pushToken && session.brokerUrl && (uiResult?.trustDevice || deviceTrusted)) {
            // A wallet found through the popup keeps the name it has there.
            forgetHandles(idpBase, sessions.saveDeviceHint(session.pushToken, session.brokerUrl,
                uiResult?.deviceLabel ?? deviceLabels.get(session.pushToken)));
        }

        // 7. The result. The page's persistent frame renews the session and
        // establishes the sealed sessions of the hosts the wallet approved,
        // from their vouchers: the wallet uploads them before it relays the
        // result, and the window covers the same-device flow, where the
        // upload lands as the person switches back from the wallet.
        const approved = apps.length && (!!uiResult?.sessionRelay || !!uiResult?.completedViaPoll)
            ? { hosts: apps, waitMs: uiResult?.completedViaPoll ? SAME_DEVICE_VOUCHER_WINDOW_MS : CEREMONY_VOUCHER_WINDOW_MS }
            : undefined;
        window.parent.postMessage(
            {
                type: 'privasys:result',
                result: {
                    sessionToken: tokens.access_token,
                    sessionId: oidcSessionId,
                    accessToken: tokens.access_token,
                    method,
                    ...(approved ? { apps: approved } : {}),
                },
            },
            parentOrigin,
        );
    } catch (err) {
        (held as HeldPopup | null)?.cancel();
        const msg = err instanceof Error ? err.message : 'Authentication failed';
        if (isGateOutcome(msg)) {
            // The gate shows how it ended and stays on it.
            window.parent.postMessage({ type: 'privasys:result', result: gateOutcomeResult(msg) }, parentOrigin);
        } else if (msg === 'Authentication cancelled' || msg === 'AuthUI destroyed') {
            window.parent.postMessage({ type: 'privasys:cancel' }, parentOrigin);
        } else {
            const errorCode = err instanceof Error
                ? (err as Error & { code?: string }).code
                : undefined;
            window.parent.postMessage(
                { type: 'privasys:error', error: msg, ...(errorCode ? { errorCode } : {}) },
                parentOrigin,
            );
        }
    } finally {
        activeUI = null;
    }
    return;
}

// A headless page's choice: only the embedding page may make it, and
// the gate itself checks it against what it offers.
export async function onGateStart({ data }: MessageContext): Promise<void> {
    const choice = sanitiseChoice(data.choice);
    if (choice && activeUI) activeUI.start(choice);
    return;
}

/** Tells privasys.id to forget reach handles this browser no longer keeps.
 *  Best effort: an unused handle lapses on its own. */
/** How long the result waits for the browser handle. */
const BROWSER_ENTRY_WAIT_MS = 6_000;

/**
 * The person pressed to have this browser remembered for every site: ask
 * privasys.id for the account's browser handle, with a proof by this frame's
 * key, and hand it to the waiting popup, which keeps it in the storage every
 * site shares. The handle goes from privasys.id to this frame and from this
 * frame to the popup of this same origin: never to the page, the relay or
 * this site's storage. Any refusal closes the popup and stores nothing.
 */
async function settleBrowserEntry(idpBase: string, sessionId: string, held: HeldPopup | null, brokerUrl: string, label?: string): Promise<void> {
    if (!held) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
        const asked = (async (): Promise<string | undefined> => {
            const resp = await postWithProof(`${idpBase}/session/browser-handle`, {
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ session_id: sessionId }),
            });
            if (!resp.ok) return undefined;
            const out = await resp.json() as { handle?: unknown };
            return isBrowserHandle(out.handle) ? out.handle : undefined;
        })();
        const late = new Promise<undefined>((resolve) => { timer = setTimeout(() => resolve(undefined), BROWSER_ENTRY_WAIT_MS); });
        const handle = await Promise.race([asked, late]);
        if (!handle) { held.cancel(); return; }
        await Promise.race([held.send({ op: 'store', pushToken: handle, brokerUrl, ...(label ? { label } : {}) }), late]);
    } catch {
        held.cancel();
    } finally {
        clearTimeout(timer);
    }
}

function forgetHandles(idpBase: string, handles: string[]): void {
    for (const handle of handles) {
        void fetch(`${idpBase}/session/reach-handle/forget`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ handle }),
            keepalive: true,
        }).catch(() => undefined);
    }
}
