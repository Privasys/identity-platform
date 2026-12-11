// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Platform access token (`at+jwt`) — the wallet's bearer for control-plane +
 * confidential-app APIs that verify a real OIDC JWT (not the opaque
 * `wallet:<token>` session), e.g. the management service's data-keys/grant and
 * the Drive enclave.
 *
 * Minted via the IdP's API-key flow (the confidential-ai "API key" pattern):
 * POST /api-keys with the wallet session bearer returns a long-lived,
 * session-revocable `at+jwt` bound to the user's identity. Cached + re-minted
 * before expiry. Distinct from services/wia.ts (device attestation) and the
 * `wallet:<token>` FIDO2 session.
 */

import * as SecureStore from '@/utils/storage';
import { authenticate as fido2Authenticate } from './fido2';
import { ensurePrivasysSession } from './privasys-id';
import { isDemo } from '@/services/demo/gate';
import { useAuthStore } from '@/stores/auth';
import { DEFAULT_AUDIENCE, audienceFor, knownAudiences } from '@/services/platforms';
import { base64urlToBytes } from '@/utils/encoding';
import { withTimeout } from '@/utils/timeout';

const IDP_BASE_URL = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/**
 * The audience a key is minted for when the call names no host (privasys.id's
 * own routes). A call to a named host takes its platform's audience instead
 * (services/platforms.ts): each platform accepts only its own, so a key for
 * one never reaches another.
 */
const PLATFORM_AUDIENCE = DEFAULT_AUDIENCE;

const STORE_KEY = 'privasys.platform-token';

/**
 * Drive's OIDC client. Every app sees the holder by its own identifier (the
 * IdP's per-app subjects), and Drive's is the one its sign-in gives, so the
 * wallet calls Drive with a key minted FOR Drive's client: the same
 * identifier Drive's web sign-in carries.
 *
 * The key is addressed to that one Drive (`app:<its attested app id>`), never
 * to the platform: Drive refuses a platform key. While Drive's client is in
 * the IdP's legacy shared mode the key names the account, as Drive knows the
 * holder today; once it has subjects of its own, the IdP addresses the key to
 * the client instead.
 */
const DRIVE_CLIENT_ID = process.env['EXPO_PUBLIC_DRIVE_CLIENT_ID'] || 'privasys-drive';
/**
 * The Drive host the wallet last resolved (services/drive.ts records it): the
 * control plane's word, so it only says which screen a push opens. Never where
 * a key goes.
 */
const DRIVE_HOST_KEY = 'privasys.drive.host';

/** Recorded by services/drive.ts whenever it resolves Drive's host. */
export async function rememberDriveHost(host: string): Promise<void> {
    try {
        await SecureStore.setItemAsync(DRIVE_HOST_KEY, host);
    } catch {
        /* the next resolve records it again */
    }
}

/** The app id Drive's attestation carried when the wallet last attested it. */
const DRIVE_APP_KEY = 'privasys.drive.appId';

const normaliseAppId = (id: string) => id.toLowerCase().replace(/-/g, '');

/**
 * The wallet's Drive as it attested it: this host, as this app. One record,
 * written only once the attestation of that host carried that app id, because
 * Drive's key opens the holder's files at whoever holds it. A host from
 * anywhere else (the control plane's answer, a stored grant) never gets it.
 */
const DRIVE_ATTESTED_KEY = 'privasys.drive.attested';

interface AttestedDrive {
    host: string;
    appId: string;
}

/** Recorded by services/drive.ts attestDrive, from what it just verified. */
export async function rememberAttestedDrive(host: string, appId: string): Promise<void> {
    const id = normaliseAppId(appId);
    try {
        // Where an earlier attestation stands, it must not outlive this one.
        await SecureStore.deleteItemAsync(DRIVE_ATTESTED_KEY);
        await SecureStore.setItemAsync(DRIVE_ATTESTED_KEY, JSON.stringify({ host, appId: id }));
        await SecureStore.setItemAsync(DRIVE_APP_KEY, id);
    } catch {
        /* the next attestation records it again */
    }
}

/** The Drive this wallet attested, or null. */
export async function attestedDrive(): Promise<AttestedDrive | null> {
    try {
        const d = JSON.parse((await SecureStore.getItemAsync(DRIVE_ATTESTED_KEY)) ?? 'null') as Partial<AttestedDrive> | null;
        return typeof d?.host === 'string' && d.host && typeof d.appId === 'string' ? { host: d.host, appId: d.appId } : null;
    } catch {
        return null;
    }
}

/** Whether `appId` is the app id Drive attested. A push names its sender's
 *  app id (the control plane's, from the app's attested identity), while its
 *  host may be the app's custom domain, so the id is what identifies Drive. */
export async function isDriveAppId(appId: string): Promise<boolean> {
    try {
        const known = await SecureStore.getItemAsync(DRIVE_APP_KEY);
        return !!appId && !!known && known === normaliseAppId(appId);
    } catch {
        return false;
    }
}

export async function isDriveHost(host: string): Promise<boolean> {
    try {
        return !!host && (await SecureStore.getItemAsync(DRIVE_HOST_KEY)) === host;
    } catch {
        return false;
    }
}

/** The audience of a key for the Drive with this attested app id. */
function driveAudience(appId: string): string {
    const id = normaliseAppId(appId);
    if (!/^[0-9a-f]{32}$/.test(id)) throw new Error('not an app id');
    return `app:${id}`;
}

/** A Drive's own key when one is cached, or null. Never asks for Face ID. */
export async function cachedDriveToken(appId: string): Promise<string | null> {
    try {
        return await getCachedPlatformToken(driveAudience(appId), DRIVE_CLIENT_ID);
    } catch {
        return null;
    }
}

/**
 * Where a key is cached. Each audience has its own slot, so a call to one
 * platform never evicts the other's key (and asks for Face ID to mint it
 * back). The platform's own audience keeps the slot it always had.
 *
 * Secure storage takes letters, digits, ".", "-" and "_" in a name and throws
 * on anything else. Until 1.5.15 the audience followed an "@", so no key but
 * the default platform's was ever kept, and each use asked for Face ID again.
 * The audience is also in the value and checked on reading, so two that map to
 * one name are never mistaken for each other.
 */
function storeKeyFor(clientId?: string, audience: string = PLATFORM_AUDIENCE): string {
    const base = clientId ? `${STORE_KEY}.${clientId}` : STORE_KEY;
    return audience === PLATFORM_AUDIENCE ? base : `${base}_${audience.replace(/[^A-Za-z0-9._-]/g, '_')}`;
}

/** The names of every key kept, so the wipe finds them all. */
const SLOTS_KEY = 'privasys.platform-token.slots';

async function keptSlots(): Promise<string[]> {
    try {
        const list = JSON.parse((await SecureStore.getItemAsync(SLOTS_KEY)) ?? '[]') as unknown;
        return Array.isArray(list) ? list.filter((k): k is string => typeof k === 'string') : [];
    } catch {
        return [];
    }
}

/** One at a time, so two keys kept together are both listed. */
let keeping: Promise<void> = Promise.resolve();

function keep(slot: string, stored: StoredToken): Promise<void> {
    keeping = keeping
        .then(async () => {
            const slots = await keptSlots();
            // Listed first: a name without a key is harmless, a key no wipe
            // finds is not.
            if (!slots.includes(slot)) await SecureStore.setItemAsync(SLOTS_KEY, JSON.stringify([...slots, slot]));
            await SecureStore.setItemAsync(slot, JSON.stringify(stored));
            // Drive's key before 1.5.15 was an account key Drive refuses.
            if (stored.clientId === DRIVE_CLIENT_ID) await SecureStore.deleteItemAsync(storeKeyFor(DRIVE_CLIENT_ID));
        })
        .catch((e) => {
            // The call goes on with the key it has; the next one asks again.
            console.warn('[platform-token] a key could not be kept:', e instanceof Error ? e.message : e);
        });
    return keeping;
}
/** Re-mint this long before expiry so a call never rides an about-to-die token. */
const REFRESH_SKEW_MS = 24 * 60 * 60 * 1000; // 1 day

interface StoredToken {
    token: string;
    expiresAt: number; // unix ms
    audience: string;
    /** The OIDC client the key names the holder for, or none (the platform). */
    clientId?: string;
    /** credentialId of the identity the token was minted under — a cached
     *  token is only valid while the wallet's active platform identity is
     *  still that credential (see activePlatformCredentialId). */
    mintedBy?: string;
}

const inflight = new Map<string, Promise<string>>();

/**
 * The credential of the wallet's ACTIVE platform identity — the same
 * newest-wins privasys.id credential the sign-in ceremonies assert
 * (connect.tsx via getCredentialForRp), so the Drive the wallet opens is
 * the SAME drive the user sees after a web sign-in. Only a device with no
 * platform credential at all falls back to the canonical slot account.
 * (Minting on the canonical slot unconditionally is how the Drive tab
 * ended up on a different — empty — tenant than drive.privasys.org.)
 */
function activePlatformCredentialId(): string {
    const store = useAuthStore.getState();
    return (
        store.getCredentialForRp('privasys.id')?.credentialId ??
        store.privasysId?.credentialId ??
        ''
    );
}

/**
 * Whether this wallet holds a privasys.id identity a platform token could be
 * minted for. A list that found no token is a failure to load only then: a
 * wallet with no identity has nothing waiting to miss.
 */
export function hasPlatformIdentity(): boolean {
    return !isDemo() && activePlatformCredentialId() !== '';
}

/**
 * A valid platform `at+jwt`. Returns a cached one when unexpired; otherwise
 * mints a fresh one via the IdP (which may require a wallet sign-in, i.e. a
 * biometric — so call this from a user-initiated flow, not cold start).
 */
async function getPlatformToken(audience = PLATFORM_AUDIENCE, clientId?: string): Promise<string> {
    // The demo holds no account and must never start a sign-in: every caller
    // already copes with a token it cannot get.
    if (isDemo()) throw new Error('no platform token in the demo');
    const cached = await readCached(audience, clientId);
    if (cached) return cached;
    const key = storeKeyFor(clientId, audience);
    const running = inflight.get(key);
    if (running) return running;
    const p = mint(audience, clientId).finally(() => {
        inflight.delete(key);
    });
    inflight.set(key, p);
    return p;
}

/**
 * The cached platform token, or null when there is none worth using. Never
 * mints, so never prompts: for background checks that must not put a Face ID
 * sheet in front of someone who did not ask for anything.
 */
async function getCachedPlatformToken(audience = PLATFORM_AUDIENCE, clientId?: string): Promise<string | null> {
    if (isDemo()) return null;
    return readCached(audience, clientId);
}

/** Drop every cached platform token and what the wallet recorded about Drive. */
export async function clearPlatformToken(): Promise<void> {
    const keys = (await knownAudiences()).flatMap((a) => [
        storeKeyFor(undefined, a),
        storeKeyFor(DRIVE_CLIENT_ID, a),
    ]);
    await keeping;
    toEnd.clear();
    for (const key of new Set([...keys, ...(await keptSlots()), SLOTS_KEY, DRIVE_HOST_KEY, DRIVE_APP_KEY, DRIVE_ATTESTED_KEY])) {
        try {
            await SecureStore.deleteItemAsync(key);
        } catch {
            /* ignore */
        }
    }
}

async function readCached(audience: string, clientId?: string): Promise<string | null> {
    try {
        const raw = await SecureStore.getItemAsync(storeKeyFor(clientId, audience));
        if (!raw) return null;
        const s = JSON.parse(raw) as StoredToken;
        if (
            s.audience === audience &&
            s.token &&
            s.expiresAt - REFRESH_SKEW_MS > Date.now() &&
            s.mintedBy === activePlatformCredentialId()
        ) {
            return s.token;
        }
        return null;
    } catch {
        return null;
    }
}

async function mint(audience: string, clientId?: string): Promise<string> {
    const sessionToken = await platformSessionToken();
    const res = await fetch(`${IDP_BASE_URL}/api-keys`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer wallet:${sessionToken}`
        },
        body: JSON.stringify(
            clientId ? { label: 'Privasys Wallet', audience, client_id: clientId } : { label: 'Privasys Wallet', audience },
        )
    });
    if (!res.ok) {
        throw new Error(`mint platform token failed (${res.status}): ${(await res.text()).slice(0, 200)}`);
    }
    const body = (await res.json()) as { token: string; expires_at: number };
    if (!body.token) throw new Error('mint platform token: no token in response');
    const stored: StoredToken = {
        token: body.token,
        expiresAt: (body.expires_at ?? Math.floor(Date.now() / 1000) + 3600) * 1000,
        audience,
        clientId,
        mintedBy: activePlatformCredentialId()
    };
    await keep(storeKeyFor(clientId, audience), stored);
    if (toEnd.size > 0) void endWaiting(`wallet:${sessionToken}`);
    return body.token;
}

/**
 * A `wallet:<token>` session for the active platform identity: authenticate
 * with the same newest-wins privasys.id credential the ceremonies use, so the
 * minted at+jwt carries the sub the user's web sessions (and therefore their
 * Drive tenant) ride. Falls back to the canonical slot session when the
 * device has no platform credential.
 */
async function platformSessionToken(): Promise<string> {
    return (await platformSession()).sessionToken;
}

/**
 * The same session as platformSessionToken, with the account it is for: the
 * platform identity's privasys.id user id (the sub the platform knows), or
 * the main account's when the device has no platform credential. Costs one
 * Face ID.
 */
export async function platformSession(): Promise<{ sessionToken: string; userId: string | undefined }> {
    const cred = useAuthStore.getState().getCredentialForRp('privasys.id');
    if (!cred) {
        const s = await ensurePrivasysSession();
        return { sessionToken: s.sessionToken, userId: s.userId };
    }
    const result = await fido2Authenticate(
        'privasys.id',
        cred.keyAlias,
        cred.credentialId,
        '', // no browser session relay
        cred.serverRpId ?? 'privasys.id'
    );
    if (!result.sessionToken) {
        throw new Error('No sessionToken from platform authenticate');
    }
    return { sessionToken: result.sessionToken, userId: result.userId };
}

/**
 * Forget a cached token privasys.id refused (401): the session it names was
 * ended, by a sign-out from another device or Access > Active Sessions. The
 * token's own expiry says nothing about that, so without this the wallet would
 * keep sending a dead token for the rest of its year. Only the token refused
 * is dropped, never one minted since.
 */
export async function dropPlatformToken(
    token: string,
    clientId?: string,
    audience: string = PLATFORM_AUDIENCE,
): Promise<void> {
    try {
        const key = storeKeyFor(clientId, audience);
        const raw = await SecureStore.getItemAsync(key);
        if (!raw || (JSON.parse(raw) as StoredToken).token !== token) return;
        await SecureStore.deleteItemAsync(key);
        console.warn('[platform-token] privasys.id refused the cached token; dropped it');
    } catch {
        /* nothing cached, or storage unavailable */
    }
}

/**
 * Make a call to privasys.id (or the platform) with the platform token, and
 * recover from a token whose session was ended.
 *
 * On a 401 the token is dropped. When `interactive` (the holder just tapped
 * something), a new one is minted, which may ask for Face ID, and the call is
 * made once more. In the background nothing prompts: the call resolves null
 * without a usable token, and the next thing the holder does mints one.
 *
 * `target` is where the call goes when that is not privasys.id (a URL or a
 * host): the key is then one for that host's platform.
 *
 * Resolves with the response and the token it was made with, or null when
 * there is no token to use. Throws only what minting throws, and, when
 * interactive, a `target` whose platform cannot be told yet.
 */
export async function callWithPlatformToken(
    call: (token: string) => Promise<Response>,
    opts: { interactive: boolean; target?: string; clientId?: string },
): Promise<{ res: Response; token: string } | null> {
    const { interactive, target, clientId } = opts;
    let audience = PLATFORM_AUDIENCE;
    if (target) {
        try {
            audience = await audienceFor(target);
        } catch (e) {
            if (interactive) throw e;
            return null;
        }
    }
    return callWithKey(call, { audience, clientId }, interactive);
}

interface Answer {
    status: number;
}

/**
 * The rule for every call that carries a key: a refused key (401) is dropped,
 * and when `interactive` a new one is made and the call made once more. `ended`
 * says whether the key is why, where the one who refused it cannot tell. `call`
 * may run twice, so it makes anything that is for one request (a proof) itself.
 */
async function callWithKey<R extends Answer>(
    call: (token: string) => Promise<R>,
    key: { audience: string; clientId?: string },
    interactive: boolean,
    ended: (token: string) => Promise<boolean> = async () => true,
): Promise<{ res: R; token: string } | null> {
    const token = interactive
        ? await getPlatformToken(key.audience, key.clientId)
        : await getCachedPlatformToken(key.audience, key.clientId);
    if (!token) return null;
    const res = await call(token);
    if (res.status !== 401 || !(await ended(token))) return { res, token };
    await dropPlatformToken(token, key.clientId, key.audience);
    void endKey(token, key.clientId === undefined);
    if (!interactive) return null;
    const fresh = await getPlatformToken(key.audience, key.clientId);
    return { res: await call(fresh), token: fresh };
}

/** The sessions of keys this wallet dropped, until privasys.id has ended them. */
const toEnd = new Set<string>();

/**
 * End a key the wallet dropped: a 401 may have another reason, and the key
 * would then stay good for the rest of its year. Best effort, and it never
 * asks for anything. A platform key can end itself. Drive's own cannot, as
 * privasys.id takes it from no one: a platform key that is kept does it, or the
 * session that makes the next key (mint).
 */
async function endKey(token: string, isPlatformKey: boolean): Promise<void> {
    const sid = sidOf(token);
    if (!sid) return;
    toEnd.add(sid);
    if (isPlatformKey) return endWaiting(token, sid);
    for (const audience of await knownAudiences().catch(() => [PLATFORM_AUDIENCE])) {
        const platformKey = await getCachedPlatformToken(audience);
        if (platformKey) return endWaiting(platformKey);
    }
}

/** End what waits, as whoever `bearer` names; `own` is its own session when it
 *  is one of them. Never throws. */
async function endWaiting(bearer: string, own?: string): Promise<void> {
    for (const sid of [...toEnd]) {
        try {
            const res = await withTimeout(
                fetch(`${IDP_BASE_URL}/sessions/${encodeURIComponent(sid)}/revoke`, {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${bearer}` },
                }),
                10_000,
                'end key',
            );
            // 404: ended before. A 401 is about the bearer: the same when it is
            // the bearer's own session, and otherwise this one waits on.
            if (res.ok || res.status === 404 || (res.status === 401 && sid === own)) toEnd.delete(sid);
        } catch {
            /* the next key made tries again */
        }
    }
}

/** The session a key names, or null. Read for privasys.id, which checks it. */
function sidOf(token: string): string | null {
    try {
        const claims = JSON.parse(new TextDecoder().decode(base64urlToBytes(token.split('.')[1]))) as { sid?: unknown };
        return typeof claims.sid === 'string' && claims.sid ? claims.sid : null;
    } catch {
        return null;
    }
}

/**
 * callWithPlatformToken's rule, for a call to a Drive with that Drive's own key.
 * `appId` is the one attested at the host the call goes to: the caller's to
 * know, so it is never looked up here.
 */
export async function callWithDriveKey<R extends Answer>(
    appId: string,
    call: (token: string) => Promise<R>,
    opts: { interactive: boolean },
): Promise<{ res: R; token: string } | null> {
    return callWithKey(call, { audience: driveAudience(appId), clientId: DRIVE_CLIENT_ID }, opts.interactive);
}

/**
 * The same rule for a call to the service at `host`: with Drive's own key at the
 * very host this wallet attested as Drive, the platform key everywhere else (the
 * connectors). Drive's key is for Drive alone, so Drive's word on it is enough.
 * The platform key is shared by every other service, so one of them refusing it
 * does not end it: privasys.id is asked first.
 *
 * With Drive's key `call` is also given the app id it is for, to pin on the
 * connection that carries it.
 */
export async function callWithHostKey<R extends Answer>(
    host: string,
    call: (token: string, appId?: string) => Promise<R>,
    opts: { interactive: boolean },
): Promise<{ res: R; token: string } | null> {
    const drive = await attestedDrive();
    if (drive?.host === host) return callWithDriveKey(drive.appId, (token) => call(token, drive.appId), opts);
    let audience: string;
    try {
        audience = await audienceFor(host);
    } catch (e) {
        if (opts.interactive) throw e;
        return null;
    }
    return callWithKey((token) => call(token), { audience }, opts.interactive, platformKeyEnded);
}

/** Whether privasys.id refuses this platform key. No answer is not a refusal. */
async function platformKeyEnded(token: string): Promise<boolean> {
    try {
        const res = await withTimeout(
            fetch(`${IDP_BASE_URL}/sessions/me`, { headers: { Authorization: `Bearer ${token}` } }),
            10_000,
            'key check',
        );
        return res.status === 401;
    } catch {
        return false;
    }
}
