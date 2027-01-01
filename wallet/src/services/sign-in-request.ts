// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What a sign-in request is, before anything of it is shown or done.
 *
 * A code or a notification only names a request. For a sign-in at privasys.id,
 * privasys.id says what it is: who asks, from which page and browser, for what,
 * and through which relays. Asked before the passkey ceremony, because
 * afterwards the request is over there; the answer is kept for the whole
 * sign-in.
 *
 * An app with passkeys of its own has no request there. The wallet shows the
 * host it connects to, and no name the request gives itself.
 */

import { sha256 } from '@/services/crypto';
import { bytesToBase64url } from '@/utils/encoding';
import { fetchAttributeApproval } from '@/services/attribute-approval-api';
import { fetchDescriptor } from '@/services/descriptor';
import { IDP_URL, isIdpHost, isSiteHost } from '@/services/idp-host';
import type { AttributeRequirements, QRPayload } from '@/services/sign-in-payload';
import { readPresentationRequest } from '@/services/presentation-request';
import type { DisclosureVoucher } from '@/services/kyc';
import { voucherRpId } from '@/services/voucher-rp';
import { notifiedRequestHeaders } from '@/services/notified-sign-in-state';

const IDP_HOST = new URL(IDP_URL).host;

/** The Privasys CLI's client id: it signs in by device code. */
const CLI_CLIENT_ID = 'privasys-cli';
/** The usage dashboard's client id: a passkey sign-in to see one app's usage. */
const INSIGHTS_CLIENT_ID = 'privasys-insights';
const APP_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The accesses a device sign-in card knows how to say. Another is not shown. */
const DEVICE_ACCESS = new Set(['platform-account-api']);

/**
 * A device request's card, from privasys.id's statement, with the binding the
 * passkey signs (wire: privasys-device-signin/v1). Undefined when privasys.id
 * states none (before the device facts). Refused when it states something the
 * card cannot show exactly: a value that is not plain, or an access this
 * wallet does not know (a newer one).
 */
function deviceCardOf(s: StatedRequest): QRPayload['deviceCard'] {
    if (s.device !== true || s.user_code === undefined) return undefined;
    const code = s.user_code;
    const platform = s.platform;
    const ip = s.started_from?.ip;
    if (typeof code !== 'string' || !/^[A-Z0-9-]{4,24}$/.test(code)) throw new RequestRefused('untrusted', 'device code');
    if (typeof platform !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(platform)) throw new RequestRefused('untrusted', 'platform');
    if (typeof ip !== 'string' || !/^[0-9A-Fa-f:.]{2,45}$/.test(ip)) throw new RequestRefused('untrusted', 'started from');
    if (typeof s.access !== 'string' || !DEVICE_ACCESS.has(s.access)) throw new RequestRefused('update', 'device access');
    if (typeof s.client_name !== 'string' || s.client_name === '' || /[\r\n]/.test(s.client_name)) {
        throw new RequestRefused('untrusted', 'service name');
    }
    return {
        userCode: code,
        platform,
        startedFrom: ip,
        access: 'platform-account-api',
        binding: deviceBinding(s.client_name, code, platform, ip, s.access),
    };
}

/** The verifier credentials to present, from the statement, read strictly. */
function presentationPart(s: StatedRequest): Pick<QRPayload, 'presentationRequest'> {
    const req = s.presentation_request === undefined ? null : readPresentationRequest(s.presentation_request);
    return req ? { presentationRequest: req } : {};
}

/**
 * A usage dashboard sign-in's card, from privasys.id's statement only: the
 * app and the host it returns to. It is a passkey sign-in and nothing else, so
 * a statement that also asks for data, a sealed session or credentials, or
 * whose page is not the return host, is refused rather than shown.
 */
function insightsPart(s: StatedRequest, claimed: Partial<QRPayload>): Pick<QRPayload, 'insightsCard'> {
    const asked = s.client_id === INSIGHTS_CLIENT_ID || s.insights !== undefined;
    if (!asked) return {};
    const i = s.insights;
    if (!i || s.client_id !== INSIGHTS_CLIENT_ID) throw new RequestRefused('untrusted', 'an insights request without its app');
    const { app_id: appId, app_name: name, return_host: host } = i;
    if (typeof appId !== 'string' || !APP_ID.test(appId)) throw new RequestRefused('untrusted', 'insights app id');
    if (typeof name !== 'string' || name === '' || name.length > 128) throw new RequestRefused('untrusted', 'insights app name');
    if (typeof host !== 'string' || !PLAIN_HOST.test(host)) throw new RequestRefused('untrusted', 'insights return host');
    if (s.page !== `https://${host}`) throw new RequestRefused('untrusted', 'insights page is not its return host');
    if (
        (s.requested_attributes ?? []).length > 0 ||
        s.presentation_request !== undefined ||
        s.device === true ||
        sealedPart(s, claimed).mode === 'session-relay'
    ) {
        throw new RequestRefused('untrusted', 'an insights request that asks for more than a sign-in');
    }
    return { insightsCard: { appId, appName: name, returnHost: host } };
}

const ORIGIN_PREFIX = 'origin:';
/** An origin client's origin, as privasys.id accepts it (idp clients/origin.go): https, or http on this computer. */
const ORIGIN = /^(https|http):\/\/([a-z0-9.-]+)(:[1-9][0-9]{0,4})?$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1']);
/** A domain or host as the card shows it: lower-case ASCII, as given, punycode included. */
const ASCII_NAME = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

/**
 * The card of a site with no registered client, from privasys.id's statement
 * only, and only when it agrees with the client id it is for: its host is the
 * origin's, its domain is the host or ends it, and it is a development site
 * exactly when the host is this computer. Anything else is refused rather
 * than shown. Its name on the card is the domain: never a name the page chose.
 */
function originSitePart(s: StatedRequest): Pick<QRPayload, 'originSite'> {
    const isOrigin = typeof s.client_id === 'string' && s.client_id.startsWith(ORIGIN_PREFIX);
    if (!isOrigin && s.origin_site === undefined) return {};
    const o = s.origin_site;
    if (!isOrigin || !o || typeof o !== 'object') throw new RequestRefused('untrusted', 'an origin client without its site');
    const m = ORIGIN.exec(s.client_id.slice(ORIGIN_PREFIX.length));
    if (!m) throw new RequestRefused('untrusted', 'origin client id');
    const [, scheme, hostname, port = ''] = m;
    const { domain, host, development } = o;
    if (typeof host !== 'string' || host !== hostname + port) throw new RequestRefused('untrusted', 'origin site host');
    if (typeof domain !== 'string' || !ASCII_NAME.test(domain) || !ASCII_NAME.test(hostname)) {
        throw new RequestRefused('untrusted', 'origin site domain');
    }
    if (hostname !== domain && !hostname.endsWith(`.${domain}`)) throw new RequestRefused('untrusted', 'origin site domain');
    const local = LOOPBACK.has(hostname);
    if (development !== local || (local && domain !== hostname) || (scheme === 'http' && !local)) {
        throw new RequestRefused('untrusted', 'origin site development');
    }
    return { originSite: { domain, host, development: local } };
}

/** The device card as a payload part, read once. */
function deviceCardPart(s: StatedRequest): Pick<QRPayload, 'deviceCard'> {
    const card = deviceCardOf(s);
    return card ? { deviceCard: card } : {};
}

/** The device sign-in binding (privasys-device-signin/v1), base64url without padding. */
export function deviceBinding(service: string, code: string, platform: string, startedFrom: string, access: string): string {
    const text = `privasys-device-signin/v1\n${service}\n${code}\n${platform}\n${startedFrom}\n${access}`;
    return bytesToBase64url(sha256(new TextEncoder().encode(text)));
}

/** How long privasys.id has to answer. */
const ASK_TIMEOUT_MS = 10_000;

/**
 * Why a request is not opened.
 * - `over`: privasys.id does not know it, or it is answered or expired
 * - `unavailable`: privasys.id did not answer; asking again may work
 * - `relay`: it names a relay the service has not registered
 * - `untrusted`: its details are not the ones the code stands for
 * - `update`: it needs a newer wallet
 * - `failed`: its details could not be read
 */
export type RefusalReason = 'over' | 'unavailable' | 'relay' | 'untrusted' | 'update' | 'failed';

export class RequestRefused extends Error {
    constructor(readonly reason: RefusalReason, detail?: string) {
        super(detail ? `${reason}: ${detail}` : reason);
        this.name = 'RequestRefused';
    }
}

/** The answer of GET /session/request. */
export interface StatedRequest {
    session_id: string;
    client_id: string;
    client_name: string;
    /** Registered for the client, but not proof that the request came from it. */
    page: string;
    user_agent: string;
    ip: string;
    relays: string[];
    requested_attributes: string[];
    attribute_requirements: AttributeRequirements;
    disclosure_vouchers: DisclosureVoucher[];
    privacy_policy_url?: string;
    device?: boolean;
    agent_name?: string;
    /** A device request (since the device facts): what its card shows. */
    user_code?: string;
    platform?: string;
    started_from?: { ip?: string };
    access?: string;
    /** Missing when the page's sign-in frame did not say (before SDK 1.4.0). */
    sealed?: { apps: string[]; sdk_pub?: string; spend?: { cap?: number } };
    /** Verifier credentials to present (F5). */
    presentation_request?: unknown;
    /** A site with no registered client (client "origin:<origin>"): what its card shows. */
    origin_site?: { domain?: unknown; host?: unknown; development?: unknown };
    /** A usage dashboard sign-in: the app whose usage it shows, from privasys.id's records. */
    insights?: { app_id?: unknown; app_name?: unknown; return_host?: unknown };
}

/** Ask privasys.id for a request. Null when it does not know it. */
export async function askRequest(sessionId: string): Promise<StatedRequest | null> {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), ASK_TIMEOUT_MS);
    try {
        // A sign-in privasys.id notified this phone of is answered only with
        // this phone's proof (services/notified-sign-in); to anyone else it is
        // unknown.
        const res = await fetch(`${IDP_URL}/session/request?session_id=${encodeURIComponent(sessionId)}`, {
            cache: 'no-store',
            signal: abort.signal,
            headers: await notifiedRequestHeaders(sessionId),
        });
        if (res.status === 404) return null;
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const s = (await res.json()) as StatedRequest;
        if (s?.session_id !== sessionId || !s.client_id || !Array.isArray(s.relays) || s.relays.length === 0) {
            throw new Error('the answer is incomplete');
        }
        return s;
    } catch (e) {
        throw new RequestRefused('unavailable', e instanceof Error ? e.message : String(e));
    } finally {
        clearTimeout(timer);
    }
}

const hostOf = (url: string): string => {
    try {
        return new URL(url).host;
    } catch {
        return '';
    }
};

/** Only a page of ASCII, so that a lookalike name does not pass for another. */
const plainPage = (page: unknown): string =>
    typeof page === 'string' && /^[\x21-\x7e]+$/.test(page) ? page : '';

const PLAIN_HOST = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$/i;

/**
 * Refuse a host that is written in any other way than letters, digits, dots and
 * hyphens. "privasys%2eid" is another name as text and privasys.id to whatever
 * opens it, so what the wallet decides and where it connects could differ.
 */
function requirePlainHosts(hosts: unknown[]): void {
    for (const h of hosts) {
        if (h !== undefined && !(typeof h === 'string' && PLAIN_HOST.test(h))) {
            throw new RequestRefused('untrusted', 'a host that is not plain');
        }
    }
}

/** The details a code or a notification points to, at its relay. */
async function readDescriptor(p: QRPayload): Promise<Partial<QRPayload>> {
    const { relayHost, hash } = p.descriptor!;
    try {
        const desc = (await fetchDescriptor(relayHost, p.sessionId, hash)) as Partial<QRPayload>;
        if (desc.sessionId !== p.sessionId) throw new RequestRefused('untrusted', 'another session');
        return desc;
    } catch (e) {
        if (e instanceof RequestRefused) throw e;
        const m = e instanceof Error ? e.message : String(e);
        if (m.includes('hash mismatch')) throw new RequestRefused('untrusted', m);
        if (m.includes('not supported')) throw new RequestRefused('update', m);
        throw new RequestRefused('failed', m);
    }
}

/**
 * The sealed part: which apps the sign-in approves, with the browser's key and
 * the spending it asks for. From privasys.id when the frame told it, else from
 * the details.
 */
function sealedPart(s: StatedRequest, claimed: Partial<QRPayload>): Partial<QRPayload> {
    if (s.sealed) {
        const [appHost, ...extraAppHosts] = s.sealed.apps;
        return appHost
            ? { mode: 'session-relay', appHost, extraAppHosts, sdkPub: s.sealed.sdk_pub, spend: s.sealed.spend }
            : {};
    }
    if (claimed.mode !== 'session-relay') return {};
    const { appHost, extraAppHosts, sdkPub, nonce, spend } = claimed;
    requirePlainHosts([appHost, ...(extraAppHosts ?? [])]);
    return { mode: 'session-relay', appHost, extraAppHosts, sdkPub, nonce, spend };
}

/** The request as privasys.id states it. */
function asStated(s: StatedRequest, claimed: Partial<QRPayload>, relay: string): QRPayload {
    // A device sign-in opens no sealed session: its passkey signs the device
    // binding, and the session-relay binding would take its place. privasys.id
    // states a device request with no apps, so this is never both; if it ever
    // were, it is refused rather than signed with either binding.
    const device = s.device === true || s.client_id === CLI_CLIENT_ID;
    if (device && sealedPart(s, claimed).mode === 'session-relay') {
        throw new RequestRefused('untrusted', 'a device sign-in with a sealed session');
    }
    return {
        origin: IDP_HOST,
        rpId: IDP_HOST,
        sessionId: s.session_id,
        brokerUrl: relay,
        clientId: s.client_id,
        // A site with no registered client is named by its domain alone.
        appName: originSitePart(s).originSite?.domain ?? (s.client_name || s.client_id),
        facts: { page: plainPage(s.page), userAgent: s.user_agent, address: s.ip },
        requestedAttributes: s.requested_attributes,
        attributeRequirements: s.attribute_requirements,
        disclosureVouchers: s.disclosure_vouchers,
        privacyPolicyUrl: s.privacy_policy_url?.startsWith('https://') ? s.privacy_policy_url : undefined,
        requestedBy: s.device ? s.agent_name || undefined : undefined,
        // privasys.id says so, or the client is the Privasys CLI, which signs
        // in by device code (servers before the device facts say nothing).
        ...(s.device === true || s.client_id === CLI_CLIENT_ID ? { device: true } : {}),
        ...deviceCardPart(s),
        ...insightsPart(s, claimed),
        ...originSitePart(s),
        // From privasys.id's statement only, never the QR's or a push's claim.
        ...presentationPart(s),
        ...sealedPart(s, claimed),
    };
}

/** The relay the page waits at, when the service has registered it. */
function registeredRelay(s: StatedRequest, named: { url?: string; host?: string }): string {
    const relay =
        named.url ? s.relays.find((r) => r === named.url)
        : named.host ? s.relays.find((r) => hostOf(r) === named.host)
        : s.relays[0];
    if (!relay?.startsWith('wss://')) throw new RequestRefused('relay', named.url ?? named.host);
    return relay;
}

/** A pushed request for more details: all of it from privasys.id. */
async function resolveStepUp(p: QRPayload): Promise<QRPayload> {
    let req: Awaited<ReturnType<typeof fetchAttributeApproval>>;
    try {
        req = await fetchAttributeApproval(p.approval ?? '');
    } catch (e) {
        throw new RequestRefused('unavailable', e instanceof Error ? e.message : String(e));
    }
    const stated = req && (await askRequest(req.session_id));
    if (!req || !stated) throw new RequestRefused('over');
    return {
        ...asStated(stated, {}, registeredRelay(stated, {})),
        mode: 'attribute-step-up',
        appHost: undefined,
        extraAppHosts: undefined,
        sdkPub: undefined,
        spend: undefined,
        approval: req.approval,
        addedAttributes: req.added.filter((k) => stated.requested_attributes.includes(k)),
        approvalOptions: req.options,
    };
}

/**
 * One more app for a live session at privasys.id. It has no request there: the
 * wallet shows the app it attests, and signs only when privasys.id answers with
 * this very session for the holder (see issueEncAuthForSignIn).
 */
function resolveVoucherOnly(p: QRPayload): QRPayload {
    if (!isIdpHost(p.rpId)) throw new RequestRefused('untrusted', 'not a session at privasys.id');
    requirePlainHosts([p.appHost]);
    return {
        mode: 'voucher-only',
        origin: IDP_HOST,
        rpId: IDP_HOST,
        sessionId: p.sid!,
        sid: p.sid,
        brokerUrl: '',
        appHost: p.appHost,
        sdkPub: p.sdkPub,
        clientId: p.clientId,
        site: siteHost(p.site),
        spend: spendAsk(p.spend),
    };
}

/** The host of an https page origin, or undefined for anything else. */
export function siteHost(v: unknown): string | undefined {
    if (typeof v !== 'string') return undefined;
    const m = /^https:\/\/([^/?#@]+)\/?$/i.exec(v.trim());
    const host = m?.[1].toLowerCase();
    return host && PLAIN_HOST.test(host) ? host : undefined;
}

/**
 * The spending a voucher-only push asks for, `{ cap }` in credits, as an object
 * or a JSON string (push data values may be strings). A cap that is not a
 * whole non-negative number is left out, and the card offers its default. It is
 * only where the card starts: the holder sets the cap, and the consent goes to
 * the app the wallet attested, never one the push names.
 */
export function spendAsk(v: unknown): { cap?: number } | undefined {
    let o: unknown = v;
    if (typeof o === 'string') {
        try {
            o = JSON.parse(o);
        } catch {
            return undefined;
        }
    }
    if (!o || typeof o !== 'object' || Array.isArray(o)) return undefined;
    const raw = (o as { cap?: unknown }).cap;
    const cap = typeof raw === 'string' && /^[0-9]+$/.test(raw) ? Number(raw) : raw;
    return typeof cap === 'number' && Number.isSafeInteger(cap) && cap >= 0 ? { cap } : {};
}

/**
 * The page a voucher-only request came from, when it is not the app's own:
 * the card says so. Display only.
 */
export function askedFrom(qr: QRPayload): string | undefined {
    return qr.mode === 'voucher-only' && qr.site && qr.site !== qr.appHost?.toLowerCase() ? qr.site : undefined;
}

/**
 * Whether a voucher-only request must show its card even for an app the wallet
 * already trusts: it asks to spend, or it came from another site's page.
 */
export function voucherCardNeeded(qr: QRPayload): boolean {
    return qr.mode === 'voucher-only' && (!!qr.spend || !!askedFrom(qr));
}

/** A relay's address: wss, and nothing in it but the host and a path. */
const PLAIN_RELAY = /^wss:\/\/([^/?#@\s\\]+)(\/[A-Za-z0-9._~/-]*)?$/i;

function requirePlainRelay(url: unknown): void {
    const host = typeof url === 'string' ? PLAIN_RELAY.exec(url)?.[1] : undefined;
    if (!host || !PLAIN_HOST.test(host)) throw new RequestRefused('untrusted', 'relay address');
}

/**
 * An app with passkeys of its own: nothing it says about who is asking counts.
 * The card shows its rpId, so the ceremony host, the app it approves and any
 * voucher it brings are all of that site.
 */
function asAppsOwn(claimed: QRPayload): QRPayload {
    const { origin, rpId, sessionId, brokerUrl, requestedAttributes, attributeRequirements, disclosureVouchers } = claimed;
    const apps = claimed.mode === 'session-relay' ? [claimed.appHost, ...(claimed.extraAppHosts ?? [])] : [];
    const host = typeof origin === 'string' ? origin.replace(/^https:\/\//i, '') : origin;
    requirePlainHosts([host ?? '', rpId ?? '', ...apps]);
    requirePlainRelay(brokerUrl);
    for (const h of claimed.mode === 'session-relay' ? [host, claimed.appHost ?? ''] : [host]) {
        if (!isSiteHost(h, rpId)) throw new RequestRefused('untrusted', 'a host of another site');
    }
    const ownVouchers = Array.isArray(disclosureVouchers)
        ? disclosureVouchers.filter((v) => voucherRpId(v?.token) === rpId)
        : undefined;
    return {
        origin,
        rpId,
        sessionId,
        brokerUrl,
        requestedAttributes,
        attributeRequirements,
        disclosureVouchers: ownVouchers,
        ...(claimed.mode === 'session-relay'
            ? {
                  mode: claimed.mode,
                  appHost: claimed.appHost,
                  extraAppHosts: claimed.extraAppHosts,
                  sdkPub: claimed.sdkPub,
                  nonce: claimed.nonce,
                  spend: claimed.spend,
              }
            : {}),
    };
}

/**
 * The request the sign-in runs on, from what a code or a notification carried.
 * Throws RequestRefused when there is none to show.
 */
export async function resolveSignIn(p: QRPayload): Promise<QRPayload> {
    if (p.mode === 'voucher-only') return resolveVoucherOnly(p);
    if (p.mode === 'attribute-step-up') return resolveStepUp(p);

    const stated = await askRequest(p.sessionId);
    // Before the relay is contacted: a relay learns who signs in, and when.
    if (stated && p.descriptor) registeredRelay(stated, { host: p.descriptor.relayHost });

    let claimed: QRPayload = p;
    // While frames before SDK 1.4.0 exist, a missing `sealed` means "not said",
    // and the details or the notification say it. Once every site runs 1.4.0 it
    // means that no app is approved, and this goes.
    if (p.descriptor && !stated?.sealed) {
        try {
            claimed = { ...p, ...(await readDescriptor(p)) };
        } catch (e) {
            // A notification carries enough of its own to go on without.
            if (!(e instanceof RequestRefused) || e.reason !== 'failed' || !p.rpId) throw e;
            console.warn('[CONNECT] the details could not be read; using the notification', e.message);
        }
    }
    if (stated) {
        return asStated(stated, claimed, registeredRelay(stated, { url: claimed.brokerUrl, host: p.descriptor?.relayHost }));
    }
    if (isIdpHost(claimed.origin) || isIdpHost(claimed.rpId)) throw new RequestRefused('over');
    return asAppsOwn(claimed);
}
