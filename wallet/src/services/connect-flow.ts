// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The steps of the connect flow, and what each waiting step resumes.
 *
 * A step that waits on the holder (the consent screen, the presence selfie,
 * the attribute acquisition) carries the continuation it resumes, so the
 * screen on display and what its answer does next can never disagree. Every
 * continuation runs at most once (see once), so a second tap on the same
 * screen cannot start a second ceremony.
 */

import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';
import type { SignInCeremonyResult, SignInTrust } from '@/services/sign-in-finish';
import type { QRPayload, SealedExtraApp } from '@/services/sign-in-payload';
import type { RefusalReason } from '@/services/sign-in-request';

export type Continuation = () => Promise<void>;

/** A sign-in whose ceremony has run, waiting for attributes before its relay. */
export interface PendingRelay {
    payload: QRPayload;
    /** The finished ceremony, relayed once the attributes are in. */
    ceremony: SignInCeremonyResult;
    /** What the relay does to the trusted apps: the same as on the direct path. */
    trust: SignInTrust;
    /** The attestation the ceremony ran against. */
    attestation: AttestationResult | null;
    /**
     * The primary enclave's voucher, and the companion enclaves', signed
     * when the holder approved and still in flight or done. Signed then
     * rather than at the relay because the key that signs them is
     * biometric-gated: minutes later, after the holder has added details
     * or scanned a document, the grace from that Face ID has gone and a
     * second, unexplained prompt would appear. They do not depend on
     * the details added since. Nothing can use them before the relay:
     * the browser fetches a voucher with the access token the relay
     * gives it, so an abandoned sign-in leaves one nobody can reach.
     */
    voucher: Promise<void>;
    extraApps: Promise<SealedExtraApp[]>;
    /** The spend consent, recorded only once the relay has succeeded. */
    grantSpend: () => void;
}

/**
 * What the acquisition step resumes once the holder has what the app asked
 * for.
 *
 * - `ceremony`: the sign-in itself, not run yet. Nothing reaches
 *   privasys.id before the holder has what the app asked for: the passkey
 *   ceremony is what completes the browser's sign-in there, and the voucher
 *   is what opens its sealed session, so running either first would hand
 *   the app a session while the holder was still verifying their ID.
 * - `relay`: a sign-in whose ceremony already ran, waiting to be relayed.
 */
export type AcquisitionResume =
    | { kind: 'ceremony'; run: Continuation }
    | { kind: 'relay'; pending: PendingRelay };

/**
 * Whether to ask "Sign in?" before a sign-in: when the signature has no prompt
 * of its own, and for a notification outside the grace period.
 */
export function asksFirst(o: { fromPush: boolean; inGrace: boolean; silent: boolean }): boolean {
    return o.silent || (o.fromPush && !o.inGrace);
}

/**
 * A sign-in with no enclave to approve: the holder's passkey when there is one,
 * a new one otherwise. Either may be signed without a prompt, so with
 * `askFirst` it asks "Sign in?" and does nothing more; the holder's yes runs it
 * again without.
 */
export async function signInOrRegister<C>(o: {
    credential: C | undefined;
    askFirst: boolean;
    ask: () => void;
    authenticate: (credential: C) => Promise<void>;
    register: () => Promise<void>;
}): Promise<void> {
    if (o.askFirst) {
        o.ask();
        return;
    }
    await (o.credential ? o.authenticate(o.credential) : o.register());
}

/** The steps that carry nothing but their name. */
export type PlainStep =
    /** Asking privasys.id what the request is. */
    | 'loading'
    | 'verifying'
    | 'confirm'
    /** One-time "how connecting works" cards, ahead of the FIRST approval. */
    | 'explainer'
    | 'attestation'
    | 'attestation-changed'
    | 'biometric'
    | 'authenticating'
    | 'relaying'
    | 'done';

export type FlowState =
    | { step: PlainStep }
    /** The standalone consent screen; `next` runs once the holder shares. */
    | { step: 'consent'; next: Continuation }
    /** The presence selfie; `next` runs once it is taken or skipped. */
    | { step: 'selfie'; next: Continuation }
    /** What the app asked for and the holder does not have yet. */
    | { step: 'acquire-attributes'; missing: string[]; resume: AcquisitionResume }
    /** Signed in, but the live presence check did not pass. */
    | { step: 'presence-failed'; retryable: boolean }
    /** There is no request to show. */
    | { step: 'refused'; reason: RefusalReason }
    | { step: 'error'; message: string };

export type FlowStep = FlowState['step'];

export type FlowAction =
    | { type: 'go'; step: PlainStep }
    | { type: 'ask-consent'; next: Continuation }
    | { type: 'ask-selfie'; next: Continuation }
    | { type: 'acquire'; missing: string[]; resume: AcquisitionResume }
    | { type: 'presence-failed'; retryable: boolean }
    | { type: 'refuse'; reason: RefusalReason }
    | { type: 'fail'; message: string };

export const INITIAL_FLOW: FlowState = { step: 'loading' };

/**
 * A continuation that runs at most once: later calls resolve without running
 * it again.
 */
export function once(cont: Continuation): Continuation {
    let ran = false;
    return async () => {
        if (ran) return;
        ran = true;
        await cont();
    };
}

export function flowReducer(_state: FlowState, action: FlowAction): FlowState {
    switch (action.type) {
        case 'go':
            return { step: action.step };
        case 'ask-consent':
            return { step: 'consent', next: action.next };
        case 'ask-selfie':
            return { step: 'selfie', next: action.next };
        case 'acquire':
            return { step: 'acquire-attributes', missing: action.missing, resume: action.resume };
        case 'presence-failed':
            return { step: 'presence-failed', retryable: action.retryable };
        case 'refuse':
            return { step: 'refused', reason: action.reason };
        case 'fail':
            return { step: 'error', message: action.message };
    }
}

/** Action creators. Each continuation is made one-shot as it is stored. */
export const flow = {
    go: (step: PlainStep): FlowAction => ({ type: 'go', step }),
    askConsent: (next: Continuation): FlowAction => ({ type: 'ask-consent', next: once(next) }),
    askSelfie: (next: Continuation): FlowAction => ({ type: 'ask-selfie', next: once(next) }),
    acquireThenSignIn: (missing: string[], run: Continuation): FlowAction => ({
        type: 'acquire',
        missing,
        resume: { kind: 'ceremony', run: once(run) },
    }),
    acquireThenRelay: (missing: string[], pending: PendingRelay): FlowAction => ({
        type: 'acquire',
        missing,
        resume: { kind: 'relay', pending },
    }),
    presenceFailed: (retryable: boolean): FlowAction => ({ type: 'presence-failed', retryable }),
    refuse: (reason: RefusalReason): FlowAction => ({ type: 'refuse', reason }),
    fail: (message: string): FlowAction => ({ type: 'fail', message }),
};
