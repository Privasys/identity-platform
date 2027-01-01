// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The steps of the connect flow, and what each waiting step resumes.
 *
 * A step that waits on the holder (the sign-in screen, the presence selfie,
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
 * Whether the sign-in screen is shown, for a request from an app the holder
 * already uses. It is skipped only when all five hold:
 *
 * - the holder started the sign-in by scanning the code, so the request is
 *   theirs: a notification is not, and always gets a tap;
 * - the passkey asks for Face ID itself, so the holder is still asked: a
 *   signature that shows nothing would sign without them;
 * - no agent made the request: the screen is where the holder sees that
 *   approving lets the agent act as them;
 * - privasys.id knows the request: with an app's own passkeys only the host on
 *   the screen says what is signed in to;
 * - there is nothing to decide: no data asked, or a remembered decision
 *   covers all of it.
 *
 * The one place this is decided (see signInGate).
 */
export function showsSignInScreen(o: {
    fromPush: boolean;
    silent: boolean;
    agent: boolean;
    dataDecided: boolean;
    /** A device sign-in: its card is always shown. */
    device?: boolean;
    /** An app's own passkeys: the holder always sees a screen with its host. */
    ownPasskeys?: boolean;
}): boolean {
    return o.device === true || o.ownPasskeys === true || o.fromPush || o.silent || o.agent || !o.dataDecided;
}

/**
 * What happens before a sign-in's ceremony runs: it proceeds with the set that
 * gates its disclosures, or the sign-in screen is shown and the ceremony waits
 * for the holder's approval there.
 *
 * Every ceremony (authenticate, register, the voucher-only extension, the
 * step-up approval) runs behind this gate, and nowhere else. Proceeding never
 * skips Face ID: the passkey still asks for it when it signs.
 */
/**
 * Where the app approval screen leaves its decision for the gate: the set it
 * committed. Used once. The gate takes it, so it can stand in for the screen
 * only for the ceremony that approval started, and a flow that starts again
 * (Try again, another request) clears it first. A decision left behind would
 * let a later request sign with no screen at all.
 */
export function decisionSlot(): {
    set: (approved: ReadonlySet<string>) => void;
    take: () => ReadonlySet<string> | null;
    clear: () => void;
} {
    let held: ReadonlySet<string> | null = null;
    return {
        set: (approved) => {
            held = new Set(approved);
        },
        take: () => {
            const d = held;
            held = null;
            return d;
        },
        clear: () => {
            held = null;
        },
    };
}

export type GateOutcome = { kind: 'proceed'; approved: Set<string> } | { kind: 'screen' };

export function signInGate(o: {
    fromPush: boolean;
    /** Read when the gate runs: the signing window may have opened or closed meanwhile. */
    silent: () => boolean;
    agent: boolean;
    /**
     * The set the app approval screen committed for this request, when the
     * holder has just approved it there. That screen decided the request in
     * full, so no second screen follows it.
     */
    decided: ReadonlySet<string> | null;
    /** How many attributes the sign-in screen would list. */
    planSize: number;
    /** The remembered decision covering the whole plan, or null. */
    remembered: () => ReadonlySet<string> | null;
    /** A device sign-in: always its card, and no remembered decision is read. */
    device?: boolean;
    /** An app's own passkeys: a screen each time, this one or the app approval's. */
    ownPasskeys?: boolean;
}): GateOutcome {
    if (o.device === true) return { kind: 'screen' };
    if (o.decided) return { kind: 'proceed', approved: new Set(o.decided) };
    const remembered = o.planSize === 0 ? new Set<string>() : o.remembered();
    const screen = showsSignInScreen({
        fromPush: o.fromPush,
        silent: o.silent(),
        agent: o.agent,
        dataDecided: remembered !== null,
        ownPasskeys: o.ownPasskeys,
    });
    return screen || !remembered ? { kind: 'screen' } : { kind: 'proceed', approved: new Set(remembered) };
}

/** The steps that carry nothing but their name. */
export type PlainStep =
    /** Asking privasys.id what the request is. */
    | 'loading'
    | 'verifying'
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
    /** The sign-in screen; `next` runs once the holder approves. */
    | { step: 'sign-in'; next: Continuation }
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
    | { type: 'ask-sign-in'; next: Continuation }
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
        case 'ask-sign-in':
            return { step: 'sign-in', next: action.next };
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
    askSignIn: (next: Continuation): FlowAction => ({ type: 'ask-sign-in', next: once(next) }),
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
