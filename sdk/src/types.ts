// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import type { AttributeRequirements, DisclosureVoucher } from './qr';

/** Configuration for a Privasys Auth request. */
export interface AuthConfig {
    /** The relying party ID (e.g., "myapp.apps.privasys.org"). */
    rpId: string;
    /**
     * Hostname (no scheme) of the IdP that runs the FIDO2 ceremony for
     * this app. Defaults to `"privasys.id"`. Set this only if you are
     * running a self-hosted IdP. The wallet uses this as the `origin`
     * in `clientDataJSON` and as the host it POSTs `/fido2/*` against.
     */
    idpOrigin?: string;
    /** WebSocket URL for the auth broker relay. */
    brokerUrl: string;
    /** Whether to require attestation verification on the wallet. */
    attestation?: 'required' | 'preferred' | 'none';
    /** Timeout in milliseconds (default: 120000). */
    timeout?: number;
    /** Attribute keys the relying party needs from the wallet (e.g. ["email", "name"]). */
    requestedAttributes?: string[];
    /** Per-attribute essential/assurance hints from the IdP authorize
     *  response. Gov attributes need these — without them the wallet treats
     *  every request as 'any' assurance and gov disclosure never happens. */
    attributeRequirements?: AttributeRequirements;
    /** Paid-disclosure vouchers from the IdP authorize response. The wallet
     *  relays them to the issuing enclave; gov claims cannot mint without. */
    disclosureVouchers?: DisclosureVoucher[];
    /** Human-readable app name displayed in the wallet during consent. */
    appName?: string;
    /** URL to the app's privacy policy. Shown to the user when sharing attributes. */
    privacyPolicyUrl?: string;
    /** OIDC client_id of the relying party. Forwarded to the wallet (QR
     *  descriptor / push payload) so it can anchor the EncAuth voucher on
     *  the same IdP session row (`sid`) the issued JWT will carry. */
    clientId?: string;
    /**
     * privasys.id's notify endpoint (`https://privasys.id/session/notify`).
     * A remembered wallet held as a reach handle (`prh1.…`) is notified
     * there, on every phone of its identity; a phone's push token is
     * notified through the relay, as before.
     */
    notifyUrl?: string;
}

/** Attestation information returned from the wallet. */
export interface AttestationInfo {
    teeType: 'sgx' | 'tdx';
    mrenclave?: string;
    mrtd?: string;
    codeHash?: string;
    configRoot?: string;
    quoteVerificationStatus?: string;
    valid: boolean;
}

/** Result of a successful authentication. */
export interface AuthResult {
    /** Opaque session token issued by the enclave. */
    sessionToken: string;
    /** Attestation info if the wallet verified the enclave. */
    attestation?: AttestationInfo;
    /** The session ID used for this authentication. */
    sessionId: string;
    /** How to reach the wallet for a future sign-in: a reach handle from
     *  privasys.id (`prh1.…`, every phone of the identity, this site
     *  only), or a phone's push token from an older wallet. */
    pushToken?: string;
    /** The answering phone's own push token, kept beside a reach handle: an
     *  app approval goes to the phone through the relay, which knows no
     *  handle. Used for that and nothing else. */
    approvalToken?: string;
    /** The name the wallet gives this phone (its model, or what the holder
     *  renamed it to). Absent from wallets that predate it. */
    deviceLabel?: string;
    /** Profile attributes from the wallet or social IdP (keyed by OIDC claim name). */
    attributes?: Record<string, string>;
    /**
     * Session-relay binding returned by the wallet when the QR opted into
     * `mode: 'session-relay'`. The SDK uses these to derive the AES-GCM key
     * shared with the enclave and instantiate a `PrivasysSession`.
     */
    sessionRelay?: SessionRelayBinding;
}

/**
 * Wallet-attested session-relay binding. Returned to the SDK over the
 * broker so the SDK can complete its half of the ECDH handshake.
 */
export interface SessionRelayBinding {
    /** Opaque session id (>=16 bytes), base64url. */
    sessionId: string;
    /** Enclave's ephemeral P-256 public key (SEC1 uncompressed, base64url). */
    encPub: string;
    /** Enclave-side session expiry, epoch **seconds** (crypto-contract §3).
     *  Legacy Go enclaves sent epoch ms; consumers normalise via the
     *  `< 1e12 → seconds` heuristic until those are gone. */
    expiresAt: number;
}

/** An active session with an enclave. */
export interface AuthSession {
    /** The session token. */
    token: string;
    /** The RP this session is with. */
    rpId: string;
    /** When this session was established (epoch ms). */
    authenticatedAt: number;
    /** How to reach the wallet that authenticated for a later SIGN-IN: a
     *  reach handle, or a phone's push token (if available). */
    pushToken?: string;
    /** The phone's own push token, for the approval of an app's enclave (see
     *  {@link AuthResult.approvalToken}). Read it with `approvalTokenOf`. */
    approvalToken?: string;
    /**
     * The sign-in was the wallet: the access token from the code exchange
     * carried the identity provider's `wallet` marker. A refreshed token does
     * not, and a later sign-in on this device keeps an earlier wallet's push
     * token, so this is the record. Absent on a session stored before it.
     */
    wallet?: boolean;
    /** How the person signed in. */
    method?: 'wallet' | 'passkey' | 'social';
    /** Broker WebSocket URL used for this session (needed for push auth). */
    brokerUrl?: string;
    /** OIDC refresh token for silent session renewal (replaces push-based renewal). */
    refreshToken?: string;
    /** OIDC client_id used for this session (needed for refresh_token grant). */
    clientId?: string;
    /**
     * The named attribute keys the /authorize request that minted this session
     * carried (the raw `attributes` config, not the IdP-filtered grant).
     * connect() compares the current config against these to detect a WIDENED
     * request — a session minted for fewer attributes must not be silently
     * restored. The raw request is the right comparison base: a key the IdP
     * dropped (unknown, or outside the client whitelist) never appears in the
     * granted set, so comparing against the grant would re-trigger the
     * ceremony on every connect() for an attribute that can never arrive.
     */
    requestedAttributes?: string[];
    /** The scope string the /authorize request that minted this session
     *  carried. A scope token added since widens the reachable attribute set
     *  the same way a named key does. */
    scope?: string;
    /**
     * The platform audience of the page this session was signed in from, as
     * the identity provider's published platform list placed that page. Pages
     * of one platform never see another's session.
     */
    platform?: string;
}

/** Events emitted by the auth client. */
export interface AuthEvents {
    /** Called when authentication completes successfully. */
    onAuthenticated?: (result: AuthResult) => void;
    /** Called when the session expires or is invalidated. */
    onSessionExpired?: (rpId: string) => void;
    /** Called when the auth state changes (e.g., waiting, scanning, connected). */
    onStateChange?: (state: AuthState) => void;
    /** Called on error. */
    onError?: (error: Error) => void;
}


/** The current state of an auth request. */
export type AuthState =
    | 'idle'
    | 'waiting-for-scan'
    | 'wallet-connected'
    | 'authenticating'
    | 'complete'
    | 'error'
    | 'timeout';
