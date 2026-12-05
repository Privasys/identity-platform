// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Checking and answering an app form (services/app-form). Kept apart from the
 * parser so the stores that only read forms do not load the native modules
 * this needs.
 *
 * Before a form is shown, the wallet establishes that the app itself sent it,
 * without trusting the platform for that:
 *   1. the host is exactly `<app name>.apps[.test].privasys.org`, the app's own
 *      platform hostname (never a custom domain, whose TLS may end at the
 *      gateway);
 *   2. the enclave there attests the app id the notification named;
 *   3. its attestation is verified through the attestation service, in the
 *      holder's chosen mode;
 *   4. inside that channel the app confirms it has this exact form open (by
 *      its reference and the SHA-256 of the form string).
 * Only then are the buttons offered, and the answer goes to that same host.
 */

import { attestEnclave, inspectAttestation, type AttestationResult } from '@/services/attestation';
import { resolveStepUpCredential, type StepUpAssertionOptions } from '@/services/attribute-approval-api';
import { getAttestationServerToken } from '@/services/app-attest';
import { signBoundApproval } from '@/services/fido2';
import { callWithPlatformToken } from '@/services/platform-token';
import { demo, isDemo } from '@/services/demo/gate';
import { appIdFromOids } from '@/services/release-provenance';
import { useSettingsStore } from '@/stores/settings';
import { withTimeout } from '@/utils/timeout';
import type { AppForm } from '@/services/app-form';
import { makeRaTlsFetch } from '../../modules/native-ratls/src/index';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
const IDP_ORIGIN = new URL(IDP_BASE).hostname;

/** Why a form could not be shown or answered, in terms the screen can explain. */
export type AnswerFailure =
    | 'signed-out' // no privasys.id session on this phone
    | 'no-passkey' // this phone holds no passkey for the identity
    | 'mismatch' // what the IdP would bind is not what the holder saw
    | 'gone' // already answered, expired, or not this holder's
    | 'not-the-app' // the host is not this app's own, or attests another app
    | 'unverified' // the app's attestation did not verify
    | 'not-confirmed' // the attested app does not have this form open
    | 'unreachable' // the app could not be reached or refused the answer
    | 'cancelled'; // the holder did not complete the biometric

export class AnswerError extends Error {
    constructor(readonly reason: AnswerFailure, message?: string) {
        super(message ?? reason);
    }
}

/**
 * An app's own platform hostname: one label under the platform's enclave
 * zones, no port. Not a custom domain, not a deeper name.
 */
export const ANSWER_HOST = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.apps(\.test)?\.privasys\.org$/;

/** Whether `host` is exactly the platform hostname of the app named `slug`. */
export function hostIsApp(host: string | undefined, slug: string | undefined): boolean {
    if (!host || !slug || !ANSWER_HOST.test(host)) return false;
    return host === `${slug}.apps.privasys.org` || host === `${slug}.apps.test.privasys.org`;
}

/** Normalise an app id to its dashless lowercase form, for comparing. */
export function sameApp(a: string, b: string): boolean {
    const n = (s: string) => s.toLowerCase().replace(/-/g, '');
    return !!a && !!b && n(a) === n(b);
}

/**
 * Whether a form that failed its source check is removed at once. The app
 * saying it is not waiting (someone else answered, or it was withdrawn) and a
 * host that is not the app's are final. An app that could not be reached or
 * verified may be restarting, so that form stays for the holder to try again.
 */
export function removedWhenRefused(reason: AnswerFailure): boolean {
    return reason === 'not-confirmed' || reason === 'not-the-app';
}

/** JSON headers carrying a platform token. */
export function bearerJson(token: string): Record<string, string> {
    return { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
}

/**
 * The first call of an answer, made with the platform token. A token whose
 * session was ended elsewhere (signed out from another device) is replaced,
 * with one Face ID, instead of failing the holder's tap (platform-token).
 * Resolves with the response and the token that made it.
 */
export async function beginWithPlatformToken(
    call: (token: string) => Promise<Response>,
): Promise<{ res: Response; token: string }> {
    let begun: Awaited<ReturnType<typeof callWithPlatformToken>>;
    try {
        begun = await callWithPlatformToken(call, { interactive: true });
    } catch (e) {
        throw new AnswerError('signed-out', `no privasys.id token: ${String(e)}`);
    }
    if (!begun) throw new AnswerError('signed-out');
    if (begun.res.status === 401) throw new AnswerError('signed-out', 'privasys.id refused the token at begin (401)');
    return begun;
}

/** A form or an approval, by its reference and the digest of its text. */
export interface ConfirmedItem {
    id: string;
    digest: string;
}

/** What the screen shows once a form is confirmed, and links to. */
export interface ConfirmedSource {
    /** What was confirmed, and for which app. An answer is sent for nothing else. */
    appId: string;
    item: ConfirmedItem;
    host: string;
    attestation: AttestationResult;
    mode: 'deterministic' | 'challenge';
    challenged: boolean;
}

/**
 * Establish that the app named `appId`, at its own host, sent this form.
 * Resolves with the verified attestation for the screen to offer, or throws an
 * AnswerError saying which step failed.
 */
export async function confirmFormSource(args: {
    form: AppForm;
    appId: string;
    appSlug?: string;
    platformHost?: string;
}): Promise<ConfirmedSource> {
    const { form, ...app } = args;
    const item = { id: form.id, digest: form.digest };
    if (isDemo()) return demo().confirmSource({ ...app, item });
    return confirmAppSource({
        ...app,
        item,
        confirmPath: `/.well-known/privasys/app-form?id=${encodeURIComponent(form.id)}&digest=${form.digest}`,
        confirms: (body) => body.open === true && body.form_id === form.id && body.form_digest === form.digest,
    });
}

/** The longest the check may take. Its connections have no limit of their own. */
const CONFIRM_TIMEOUT_MS = 20_000;

interface SourceArgs {
    appId: string;
    appSlug?: string;
    platformHost?: string;
    item: ConfirmedItem;
    /** Where the app confirms the item. Holds its reference and its digest. */
    confirmPath: string;
    confirms: (body: Record<string, unknown>) => boolean;
}

const running = new Map<string, Promise<ConfirmedSource>>();

/**
 * Steps 1 to 4 for anything an app sends for an answer (a form, an
 * approval): its own host, the app id attested there, a verified attestation
 * in the holder's mode, and the app confirming over that channel, at
 * `confirmPath`, that it is waiting on this exact thing.
 *
 * Asked again for the same thing while it runs, the check is joined, not
 * started over: the screen asks on every refresh of the list of messages.
 */
export function confirmAppSource(args: SourceArgs): Promise<ConfirmedSource> {
    const key = JSON.stringify([args.appId, args.appSlug, args.platformHost, args.confirmPath]);
    const joined = running.get(key);
    if (joined) return joined;
    const check = withTimeout(checkAppSource(args), CONFIRM_TIMEOUT_MS, 'app source check').finally(() => running.delete(key));
    running.set(key, check);
    return check;
}

async function checkAppSource({ appId, appSlug, platformHost, item, confirmPath, confirms }: SourceArgs): Promise<ConfirmedSource> {
    const host = platformHost ?? '';
    // 1. The app's own host, built from its own name.
    if (!hostIsApp(host, appSlug)) throw new AnswerError('not-the-app');
    let since = Date.now();
    const took = (step: string) => {
        console.log(`[ANSWER] ${step}: ${Date.now() - since} ms`);
        since = Date.now();
    };
    // Needed for step 3 and slow on some phones, so asked for now. Without one
    // the attestation does not verify.
    const token = getAttestationServerToken().catch(() => '');
    // 2. The enclave there is the app the notification named.
    let inspected: AttestationResult;
    try {
        inspected = await inspectAttestation(host);
    } catch {
        throw new AnswerError('unreachable', 'the app could not be reached');
    }
    took('app reached');
    if (!sameApp(appIdFromOids(inspected.custom_oids) ?? '', appId)) throw new AnswerError('not-the-app');
    // 3. Its attestation verifies, in the holder's mode.
    const mode = useSettingsStore.getState().verificationMode;
    const attestationServerToken = await token;
    took('wallet token');
    const outcome = await attestEnclave(host, {
        tee: inspected.tee_type ?? 'tdx',
        mode,
        attestationServerToken,
    });
    took('attestation verified');
    if (outcome.status !== 'verified' || !outcome.result) throw new AnswerError('unverified', outcome.message);
    // 4. The app confirms, inside that channel, that it is waiting on this.
    const raFetch = makeRaTlsFetch({ enclaveHost: host, platformFetch: fetch });
    let res: Response;
    try {
        res = await raFetch(`https://${host}${confirmPath}`);
    } catch {
        throw new AnswerError('unreachable', 'the app could not be reached');
    }
    took('app answered');
    // An app that is restarting or overloaded has said nothing about this
    // form. Only a clear answer counts as "not waiting": a form refused that
    // way is removed for good (removedWhenRefused).
    if (res.status >= 500 || res.status === 408 || res.status === 429) {
        throw new AnswerError('unreachable', `the app could not answer (${res.status})`);
    }
    if (!res.ok) throw new AnswerError('not-confirmed', `the app is not waiting on this (${res.status})`);
    let body: Record<string, unknown>;
    try {
        body = await res.json();
    } catch {
        throw new AnswerError('not-confirmed');
    }
    if (!body || typeof body !== 'object' || !confirms(body)) {
        throw new AnswerError('not-confirmed');
    }
    return { appId, item, host, attestation: { ...inspected, ...outcome.result }, mode, challenged: outcome.challenged };
}

/**
 * Refuse to answer anything but what the app confirmed. Before the IdP is
 * asked: it gets the holder's signature before the app sees the answer.
 */
export function requireConfirmed(source: ConfirmedSource, item: ConfirmedItem): void {
    if (source.item.id !== item.id || source.item.digest !== item.digest) {
        throw new AnswerError('mismatch', 'the app has not confirmed this');
    }
}

/**
 * Answer a form with one of its actions, to the app that confirmed it.
 * `messageId` is the IdP's id for the sent form; `form` is the form as the
 * holder saw it; `source` what `confirmFormSource` returned for it. Resolves
 * once the app has accepted the answer.
 */
export async function answerForm(args: {
    messageId: string;
    form: AppForm;
    source: ConfirmedSource;
    action: string;
}): Promise<void> {
    const { messageId, form, source, action } = args;
    const { appId, host } = source;
    requireConfirmed(source, form);
    if (!form.actions.some((a) => a.id === action)) throw new AnswerError('mismatch');
    if (!ANSWER_HOST.test(host)) throw new AnswerError('not-the-app');
    const base = `${IDP_BASE}/wallet/app-forms/${encodeURIComponent(messageId)}`;

    // 1. Begin: the IdP names what it will bind. It must be exactly this form.
    const { res: beginRes, token } = await beginWithPlatformToken((t) =>
        fetch(`${base}/begin`, { method: 'POST', headers: bearerJson(t), body: JSON.stringify({ action }) }),
    );
    const auth = bearerJson(token);
    if (beginRes.status === 404) throw new AnswerError('gone');
    if (!beginRes.ok) throw new AnswerError('unreachable', `begin failed (${beginRes.status})`);
    const begin = (await beginRes.json()) as {
        options: StepUpAssertionOptions;
        app_id: string;
        form_id: string;
        form_digest: string;
        action: string;
    };
    if (
        begin.form_digest !== form.digest ||
        begin.form_id !== form.id ||
        begin.action !== action ||
        !sameApp(begin.app_id, appId)
    ) {
        throw new AnswerError('mismatch');
    }

    // 2. The holder signs, behind the biometric, with this identity's passkey.
    const credential = resolveStepUpCredential(begin.options);
    if (!credential) throw new AnswerError('no-passkey');
    let assertion: Awaited<ReturnType<typeof signBoundApproval>>;
    try {
        assertion = await signBoundApproval(IDP_ORIGIN, credential.keyAlias, credential.credentialId, {
            ...begin.options.publicKey,
            rpId: begin.options.publicKey.rpId || credential.serverRpId,
        });
    } catch (e) {
        throw new AnswerError('cancelled', String(e));
    }

    // 3. The IdP verifies, takes the form once, and signs the answer.
    const answerRes = await fetch(`${base}/answer`, { method: 'POST', headers: auth, body: JSON.stringify({ action, assertion }) });
    if (answerRes.status === 404 || answerRes.status === 409) throw new AnswerError('gone');
    if (!answerRes.ok) throw new AnswerError('unreachable', `answer failed (${answerRes.status})`);
    const answered = (await answerRes.json()) as { answer: string; app_id: string; app_platform_host: string };
    // The answer goes where the form was confirmed, and nowhere the IdP names
    // instead.
    if (!sameApp(answered.app_id, appId) || answered.app_platform_host !== host) throw new AnswerError('mismatch');

    // 4. Over a fresh attested channel to the same host: the app id there is
    //    checked again, since the enclave may have changed since the form was
    //    confirmed.
    let attestedApp: string | undefined;
    try {
        attestedApp = appIdFromOids((await inspectAttestation(host)).custom_oids) ?? undefined;
    } catch {
        throw new AnswerError('unreachable', 'the app could not be reached');
    }
    if (!attestedApp || !sameApp(attestedApp, appId)) throw new AnswerError('not-the-app');
    const raFetch = makeRaTlsFetch({ enclaveHost: host, platformFetch: fetch });
    const res = await raFetch(`https://${host}${form.callback}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ form_id: form.id, action, answer: answered.answer }),
    });
    if (!res.ok) throw new AnswerError('unreachable', `the app refused the answer (${res.status})`);
}
