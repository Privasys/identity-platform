// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What a sign-in request carries into the connect flow, from a scanned code or
 * a push. Every field name here is the wire name the IdP and the SDK send. The
 * flow runs only on what resolveSignIn makes of it (services/sign-in-request).
 */

import type { StepUpAssertionOptions } from '@/services/attribute-approval-api';
import type { DisclosureVoucher } from '@/services/kyc';
import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';

/** Per-attribute requirement hints from the IdP, keyed by attribute key. */
export type AttributeRequirements = Record<string, { essential: boolean; assurance: string }>;

export interface QRPayload {
    origin: string;
    sessionId: string;
    rpId: string;
    brokerUrl: string;
    /** Where the rest of the request is, when it only points there. */
    descriptor?: { relayHost: string; hash: string };
    /** Where the request came from, as privasys.id saw it. Only resolveSignIn
     *  sets it: a request cannot describe itself. */
    facts?: { page: string; userAgent: string; address: string };
    requestedAttributes?: string[];
    /** Per-attribute requirement hints from the IdP, keyed by attribute key:
     *  whether each is `essential` (gates sign-in) and the `assurance` it must
     *  carry ('gov' = enclave-verified identity that cannot be self-asserted,
     *  'any' = a provider/manual value is fine). Absent on IdPs without the
     *  identity scope: callers then fall back to the email+name heuristic. */
    attributeRequirements?: AttributeRequirements;
    /** Paid-disclosure vouchers the IdP minted for the relying party, one per
     *  provider, each authorising a set of marketplace attribute keys. The
     *  wallet routes the matching voucher to the issuing enclave when disclosing
     *  a gov attribute; absent for free/unbilled requests. */
    disclosureVouchers?: DisclosureVoucher[];
    appName?: string;
    privacyPolicyUrl?: string;
    /** Optional, UNVERIFIED label naming an agent that brokered this request
     *  (CLI/agent device flow). When present the approval grants that agent a
     *  token that acts as the user, so we surface it prominently as a
     *  delegation warning. Never treat it as a verified identity. */
    requestedBy?: string;
    /**
     * A device sign-in (RFC 8628: a terminal or another device polls for the
     * result, such as `privasys auth login`): it grants that device access as
     * the holder. Its card is always shown, and no remembered decision ever
     * stands in for it or is recorded from it. Only resolveSignIn sets it.
     */
    device?: boolean;
    /**
     * A sign-in with an app's own passkeys, which privasys.id does not know:
     * a screen with its host is always shown. Only resolveSignIn sets it.
     */
    ownPasskeys?: true;
    /**
     * What a device sign-in's card shows, as privasys.id states it (since the
     * device facts), and the binding the passkey signs over exactly that:
     * base64url(SHA-256("privasys-device-signin/v1\n" + service + "\n" + code +
     * "\n" + platform + "\n" + startedFrom + "\n" + access)). privasys.id
     * recomputes it and refuses another. Only resolveSignIn sets it.
     */
    /**
     * Verifier credentials the sign-in asks to be presented (F5), as
     * privasys.id states them in GET /session/request; never taken from a QR
     * or a push. Only resolveSignIn sets it.
     */
    presentationRequest?: import('./presentation-request').PresentationRequest;
    /**
     * An app's usage dashboard (client privasys-insights), as privasys.id
     * states it: the app and the host the holder returns to. Only
     * resolveSignIn sets it; the screen is always shown for it.
     */
    insightsCard?: { appId: string; appName: string; returnHost: string };
    /**
     * A site that signs in with no registered client (client "origin:<its
     * origin>"), as privasys.id states it: its registrable domain, its full
     * host, and whether it runs on this computer. ASCII as given: never
     * decoded from punycode. Only resolveSignIn sets it.
     */
    originSite?: { domain: string; host: string; development: boolean };
    deviceCard?: {
        /** The code the terminal shows, e.g. "B33D-PGJL". */
        userCode: string;
        /** The audience the token is for, e.g. "privasys-platform-test". */
        platform: string;
        /** The address that started the sign-in. */
        startedFrom: string;
        /** What the token grants, a fixed id: "platform-account-api". */
        access: 'platform-account-api';
        binding: string;
    };
    /** 'session-relay': bootstrap a sealed session and bind the JWT (sign-in).
     *  'voucher-only': extend a LIVE session to `appHost` with one biometric:
     *  attest and issue an EncAuth voucher (no WebAuthn, no relay); `sid` is the
     *  browser's session row to write to. 'standard': plain passkey.
     *  'attribute-step-up': a pushed approval for a WIDENED attribute
     *  request: consent on the delta and one bound signature; the browser's
     *  authorize session completes via its own status poll (no relay). */
    mode?: 'session-relay' | 'voucher-only' | 'standard' | 'attribute-step-up';
    /** Step-up capability from the push (the /complete challenge param). */
    approval?: string;
    /** Step-up delta: the attribute keys this request ADDED over the standing
     *  grant. The consent screen shows these and nothing else. */
    addedAttributes?: string[];
    /** Step-up WebAuthn assertion options fetched with the pending request;
     *  the challenge commits to the session, the client and the exact
     *  requested set. */
    approvalOptions?: StepUpAssertionOptions;
    /** IdP session id (from the browser's JWT) to write the voucher to.
     *  Required for mode==='voucher-only'. */
    sid?: string;
    /** SDK ephemeral P-256 SEC1 uncompressed public key, base64url. Required
     *  when mode==='session-relay'. */
    sdkPub?: string;
    /** Hostname (no scheme) of the enclave app that hosts
     *  `/__privasys/session-bootstrap`. Different from `origin`/`rpId`,
     *  which point at the IdP. Required when mode==='session-relay'. */
    appHost?: string;
    /** Additional enclave hosts to seal in the SAME ceremony (multi-app
     *  attestation). For each, the wallet attests, bootstraps and issues an
     *  EncAuth voucher under the one unlock, so the browser can later resume a
     *  sealed session to each without another phone touch. */
    extraAppHosts?: string[];
    /** Per-session replay nonce (base64url). When omitted, `sessionId` stands
     *  in for the session-relay challenge binding. */
    nonce?: string;
    /** OIDC client_id of the relying party. Required for EncAuth voucher
     *  issuance: the voucher must land on the same IdP session row (sid)
     *  the issued JWT will carry, and that row is keyed by client_id. */
    clientId?: string;
    /** Spend consent ask: the app wants to spend the holder's platform
     *  credits on their behalf under a monthly cap (credits; 1 credit =
     *  £0.000001). Shown on the approval screen; the answer is recorded with
     *  the IdP after a successful sign-in, keyed by the app's ATTESTED id
     *  (OID 3.6), never by anything in this payload. */
    spend?: { cap?: number };
    /**
     * A voucher-only request: the host of the page that asked, as the
     * privasys.id frame names it (the push's `site`). Shown on the card when it
     * is not the app's own host, and trusted for nothing else: the enclave
     * trusts privasys.id's statement, not this. Only resolveSignIn sets it.
     */
    site?: string;
}

/**
 * Read a request, however it came. It names its session in a string (a
 * voucher-only one its `sid`, a step-up its `approval`). Throws otherwise.
 */
export function readSignInPayload(json: string): QRPayload {
    const p = JSON.parse(json) as QRPayload | null;
    const id: unknown =
        p?.mode === 'voucher-only' ? p.sid : p?.mode === 'attribute-step-up' ? p.approval : p?.sessionId;
    if (!p || typeof id !== 'string' || id.trim() === '') throw new Error('the request names no session');
    return p;
}

/** A companion enclave sealed in the same ceremony (multi-app attestation). */
export interface SealedExtraApp {
    host: string;
    att: AttestationResult;
}
