// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * FIDO2 client-side operations.
 *
 * Handles the WebAuthn registration and authentication ceremonies by
 * communicating with the FIDO2 server over an RA-TLS connection.
 */

import { bytesToBase64url as base64urlEncode, base64urlToBytes as base64urlDecode, hexToBytes } from '@/utils/encoding';
import { sha256 } from '@/services/crypto';
import * as LocalAuthentication from 'expo-local-authentication';
import { Platform } from 'react-native';

import * as NativeKeys from '../../modules/native-keys/src/index';
import * as NativeRaTls from '../../modules/native-ratls/src/index';
import { isAttestableHost } from './attestation';
import { myDeviceTag } from './devices';
import { serverIdOf } from './identities';
import { useAuthStore } from '@/stores/auth';
import { useSettingsStore } from '@/stores/settings';

const IDP_TAG_HOST = (process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id').replace(/^https?:\/\//, '').replace(/\/.*$/, '');

/**
 * This phone's device tag for a user id at privasys.id, so the IdP knows which
 * phone holds each passkey (see services/devices.ts). Null elsewhere, and never
 * fatal: a ceremony without a tag works as before.
 */
async function deviceTagAt(origin: string, userId: string | null | undefined): Promise<string | null> {
    if (origin !== IDP_TAG_HOST || !userId) return null;
    try {
        return await myDeviceTag(userId);
    } catch {
        return null;
    }
}

/** The IdP user id behind a stored passkey, or null. */
async function userIdOfCredential(credentialId: string): Promise<string | null> {
    try {
        const st = useAuthStore.getState();
        if (st.privasysId?.credentialId === credentialId) {
            const id = st.privasysId.userId;
            // The slot has held the raw 32-hex form too; the IdP keys the base64url text.
            return /^[0-9a-f]{32}$/.test(id) ? base64urlEncode(new TextEncoder().encode(id)) : id;
        }
        const c = st.credentials.find((x) => x.credentialId === credentialId);
        return c?.userHandle ? serverIdOf(c) : null;
    } catch {
        return null;
    }
}

// Timestamp of the last actual strong signing biometric — which is what unlocks
// the time-bound AndroidKeyStore key. We track this specifically (not the auth
// store's isUnlocked flag, which is re-extended at each ceremony's end WITHOUT a
// fresh biometric) so the skip window never outlives the hardware key's real
// unlock, which would resurface KEY_USER_NOT_AUTHENTICATED.
let lastSigningGateAt = 0;

/**
 * Record that a strong biometric was just shown for signing, so the next
 * {@link gateAndroidSignature} within the grace window is skipped. Call after a
 * flow shows its own strong OS biometric ahead of a batch of fido2 ceremonies.
 */
export function markSigningGate(): void {
    lastSigningGateAt = Date.now();
}

/**
 * Gate a hardware signature with the OS biometric on Android.
 *
 * The signing key is time-bound (NativeKeys.generateKey): a recent strong
 * biometric unlocks it, and the hardware signature does NOT prompt on its own.
 * So we must show the OS biometric before signing — one prompt covers the whole
 * ceremony. Re-prompting is skipped within the user's Biometric Grace Period
 * (settings.gracePeriodSec; 0 = "Always" → prompt every time), the same window
 * the rest of the wallet honours. The native key's validity window is kept ≥
 * the max grace so the key stays unlocked for the whole window. iOS is a no-op:
 * the Secure Enclave prompts on the signature itself and its own reuse window
 * covers the burst. Throws if the user cancels, so the ceremony fails cleanly
 * rather than hitting a KEY_USER_NOT_AUTHENTICATED deep in the signature.
 */
async function gateAndroidSignature(reason: string): Promise<void> {
    if (Platform.OS !== 'android') return;
    const graceMs = useSettingsStore.getState().gracePeriodSec * 1000;
    if (graceMs > 0 && Date.now() - lastSigningGateAt < graceMs) return;
    const res = await LocalAuthentication.authenticateAsync({
        promptMessage: reason,
        biometricsSecurityLevel: 'strong',
        cancelLabel: 'Cancel',
    });
    if (!res.success) throw new Error('Biometric authentication was cancelled');
    markSigningGate();
}

// ── Wire types matching the WebAuthn specification ──────────────────────
// Server returns standard PublicKeyCredentialCreationOptions / RequestOptions.
// Wallet sends standard AuthenticatorAttestationResponse / AssertionResponse.

interface CredentialCreationOptions {
    publicKey: {
        rp: { id: string; name: string };
        user: { id: string; name: string; displayName: string };
        challenge: string; // base64url
        pubKeyCredParams: Array<{ type: string; alg: number }>;
        timeout?: number;
        authenticatorSelection?: {
            authenticatorAttachment?: string;
            userVerification?: string;
        };
        attestation?: string;
    };
}

interface CredentialAssertionOptions {
    publicKey: {
        challenge: string; // base64url
        timeout?: number;
        rpId?: string;
        allowCredentials?: Array<{ type: string; id: string }>;
        userVerification?: string;
    };
}

interface CompleteResponse {
    status: string;
    sessionToken?: string;
    userId?: string;
    /**
     * The subject the browser session's client knows the holder by: the
     * account id for Privasys's own apps, a per-site subject otherwise. Goes
     * into the voucher (the enclave asserts it) and into disclosures, so the
     * site sees one identifier for the holder and no other site sees it.
     */
    subject?: string;
    /** BIP39 24-word recovery phrase. Returned ONCE on first registration. */
    recoveryPhrase?: string;
}

// ── Helpers ─────────────────────────────────────────────────────────────

/** The host and port a request to `origin` really goes to. */
function reached(origin: string): { host: string; port: number } {
    const url = new URL(`https://${origin}`);
    return { host: url.hostname, port: parseInt(url.port || '443', 10) };
}

async function fido2Fetch<T extends object>(origin: string, path: string, body?: object): Promise<T> {
    const { host, port } = reached(origin);

    // Path and status only: the bodies carry assertions and session tokens,
    // which have no place in the device log.
    console.log(`[FIDO2] fetch ${path} → ${host}:${port}`);

    // The same helper serves the identity provider and the enclave-hosted
    // session bootstrap. An enclave host gets the attested request (evidence
    // after the handshake, chain to the fleet); the identity provider is not
    // an enclave and gets an ordinary TLS connection verified against the
    // public PKI with no evidence exchange (RA-TLS v2 trust selection). The
    // FIDO2 ceremony itself carries the security on that leg.
    const options = isAttestableHost(host) ? undefined : { attestation: 'none' as const, trust: 'public' as const };
    let result;
    try {
        result = await NativeRaTls.request(
            'POST',
            host,
            port,
            path,
            body ? JSON.stringify(body) : '{}',
            undefined,
            undefined,
            options
        );
    } catch (e: any) {
        console.error(`[FIDO2] ${path} — NativeRaTls.request threw: ${e.message}`, e);
        throw e;
    }

    console.log(`[FIDO2] ${path} — status=${result.status}`);

    if (result.status < 200 || result.status >= 300) {
        throw new Error(`FIDO2 request failed (${result.status}): ${result.body.substring(0, 200)}`);
    }

    const json: T = JSON.parse(result.body);
    if ('error' in json && typeof (json as any).error === 'string') {
        const msg = (json as any).error;
        console.error(`[FIDO2] ${path} — server error: ${msg}`);
        throw new Error(`FIDO2 error: ${msg}`);
    }
    return json;
}

// ── CBOR encoding (minimal, for WebAuthn attestation objects) ───────────

/**
 * Build the attestation object CBOR for fmt="none".
 * Structure: { "fmt": "none", "attStmt": {}, "authData": <bytes> }
 */
function buildAttestationObject(authData: Uint8Array): Uint8Array {
    const parts: number[] = [];

    // Map(3)
    parts.push(0xa3);

    // "fmt" => "none"
    // key: text(3) "fmt"
    parts.push(0x63, 0x66, 0x6d, 0x74);
    // value: text(4) "none"
    parts.push(0x64, 0x6e, 0x6f, 0x6e, 0x65);

    // "attStmt" => {} (empty map, NOT a byte string)
    // key: text(7) "attStmt"
    parts.push(0x67, 0x61, 0x74, 0x74, 0x53, 0x74, 0x6d, 0x74);
    // value: map(0)
    parts.push(0xa0);

    // "authData" => bstr
    // key: text(8) "authData"
    parts.push(0x68, 0x61, 0x75, 0x74, 0x68, 0x44, 0x61, 0x74, 0x61);
    // value: bstr(authData.length)
    if (authData.length < 24) {
        parts.push(0x40 | authData.length);
    } else if (authData.length < 256) {
        parts.push(0x58, authData.length);
    } else {
        parts.push(0x59, (authData.length >> 8) & 0xff, authData.length & 0xff);
    }

    const header = new Uint8Array(parts);
    return concat([header, authData]);
}

// ── AAGUID for Privasys Wallet ──────────────────────────────────────────

// A unique AAGUID identifying the Privasys Wallet authenticator.
// Generated: f47ac10b-58cc-4372-a567-0e02b2c3d479
const PRIVASYS_WALLET_AAGUID = new Uint8Array([
    0xf4, 0x7a, 0xc1, 0x0b, 0x58, 0xcc, 0x43, 0x72, 0xa5, 0x67, 0x0e, 0x02, 0xb2, 0xc3, 0xd4,
    0x79
]);

// ── Public API ──────────────────────────────────────────────────────────

/**
 * Register a new FIDO2 credential with a server.
 *
 * @param origin  The server origin (hostname or hostname:port).
 * @param keyAlias  The hardware key alias to use (from native-keys).
 * @param browserSessionId  Session ID to relay the session token to the browser.
 * @returns The session token for the browser and the credential ID.
 */
export async function register(
    origin: string,
    keyAlias: string,
    browserSessionId: string,
    displayName?: string,
    userHandleOverride?: string,
    sessionRelay?: { sdkPub: string; appHost: string; quoteHash: string; nonce: string },
    opts?: {
        /**
         * The wallet makes the recovery phrase itself (or the identity is
         * recovered by its own key and needs none): ask the IdP not to mint
         * one. Its plaintext then never reaches the server.
         */
        clientPhrase?: boolean;
        /**
         * A device sign-in's binding (privasys-device-signin/v1, base64url):
         * the challenge the passkey signs, so it covers what the card showed.
         */
        deviceBinding?: string;
        /** A sign-in that presents verifier credentials: f5=1 on complete. */
        f5?: boolean;
    }
): Promise<{ sessionToken: string; host: string; rpId: string; credentialId: string; userHandle: string; userName: string; serverRpId: string; userId?: string; subject?: string; recoveryPhrase?: string; sessionRelay?: SessionRelayBinding }> {
    // Mirror of authenticate(): if the QR opted into session-relay we
    // must bootstrap a sealed session against the enclave app first so
    // the IdP can bind the issued JWT to the same (sdk_pub, enc_pub,
    // session_id, quote_hash, nonce) tuple. Without this, first-time
    // users (who go through registration, not authentication) end up
    // with a vanilla passkey and no Home-tab relay session — and the
    // chat UI has no sealed-transport handle to call the enclave with.
    let relay: SessionRelayBinding | undefined;
    let bindingChallengeB64: string | undefined;
    if (sessionRelay?.sdkPub) {
        if (!sessionRelay.appHost) {
            throw new Error('session-relay flow requires appHost');
        }
        const bs = await fido2Fetch<{ session_id: string; enc_pub: string; expires_at: number }>(
            sessionRelay.appHost,
            '/__privasys/session-bootstrap',
            { sdk_pub: sessionRelay.sdkPub },
        );
        relay = {
            sessionId: bs.session_id,
            encPub: bs.enc_pub,
            sdkPub: sessionRelay.sdkPub,
            expiresAt: bs.expires_at,
        };
        const binding = computeSessionRelayBinding(
            sessionRelay.nonce,
            sessionRelay.sdkPub,
            sessionRelay.quoteHash,
            relay.encPub,
            relay.sessionId,
        );
        bindingChallengeB64 = base64urlEncode(binding);
    } else if (opts?.deviceBinding) {
        bindingChallengeB64 = opts.deviceBinding;
    }

    // 1. Begin registration — get challenge and options from server.
    //    If the caller provides a userHandle (e.g. the canonical privasys.id
    //    user_id derived from the pairwise seed) use it so all of the user's
    //    devices map to the same server-side `user_id`. Otherwise generate a
    //    fresh random 32-byte handle.
    let userHandle: string;
    if (userHandleOverride) {
        userHandle = userHandleOverride;
    } else {
        const userHandleBytes = new Uint8Array(32);
        crypto.getRandomValues(userHandleBytes);
        userHandle = base64urlEncode(userHandleBytes);
    }

    let beginPath = `/fido2/register/begin?session_id=${encodeURIComponent(browserSessionId)}`;
    if (opts?.clientPhrase) {
        beginPath += '&client_phrase=1';
    }
    if (bindingChallengeB64) {
        beginPath += `&binding_challenge=${encodeURIComponent(bindingChallengeB64)}`;
    }
    const deviceTag = await deviceTagAt(origin, userHandle);
    const beginResp = await fido2Fetch<CredentialCreationOptions>(
        origin,
        beginPath,
        {
            userName: displayName || keyAlias,
            userHandle,
            ...(deviceTag ? { deviceTag } : {}),
        }
    );
    const options = beginResp.publicKey;
    if (bindingChallengeB64 && options.challenge !== bindingChallengeB64) {
        throw new Error('FIDO2 server returned a challenge that does not match the requested binding');
    }

    // 2. Generate or retrieve hardware key
    const keyInfo = await NativeKeys.generateKey(keyAlias, true);

    // 3. Build clientDataJSON
    const clientData = JSON.stringify({
        type: 'webauthn.create',
        challenge: options.challenge,
        origin: `https://${origin}`,
        crossOrigin: false
    });
    const clientDataBytes = new TextEncoder().encode(clientData);
    const clientDataB64 = base64urlEncode(clientDataBytes);

    // 4. Build authenticatorData
    //    rpIdHash (32) + flags (1) + signCount (4) + attestedCredentialData
    const rpIdHash = sha256(new TextEncoder().encode(options.rp.id));

    // Credential ID from the public key (hash of public key)
    const pubKeyBytes = base64urlDecode(keyInfo.publicKey);
    const credentialIdBytes = sha256(pubKeyBytes);

    // COSE Key encoding for P-256 (ES256)
    // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    const x = pubKeyBytes.slice(1, 33);
    const y = pubKeyBytes.slice(33, 65);
    const coseKey = buildCoseKey(x, y);

    // attestedCredentialData: AAGUID (16) + credIdLen (2) + credentialId + coseKey
    const credIdLen = new Uint8Array(2);
    credIdLen[0] = (credentialIdBytes.length >> 8) & 0xff;
    credIdLen[1] = credentialIdBytes.length & 0xff;

    const attestedCredData = concat([
        PRIVASYS_WALLET_AAGUID,
        credIdLen,
        credentialIdBytes,
        coseKey
    ]);

    // Flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
    const flags = new Uint8Array([0x45]);
    const signCount = new Uint8Array([0, 0, 0, 0]); // Initial sign count

    const authData = concat([rpIdHash, flags, signCount, attestedCredData]);

    // 5. Sign: authData || SHA-256(clientDataJSON) per WebAuthn spec
    const clientDataHash = sha256(clientDataBytes);
    const signedData = concat([authData, clientDataHash]);
    const signedDataB64 = base64urlEncode(signedData);
    await gateAndroidSignature('Confirm sign-in');
    // Signature is not carried in a fmt:"none" attestation, but signing here
    // gates the ceremony behind the biometric and proves the new key is usable.
    await NativeKeys.sign(keyAlias, signedDataB64);

    // 6. Build attestation object CBOR: { "fmt": "none", "attStmt": {}, "authData": <bytes> }
    const attestationObject = buildAttestationObject(authData);

    // 7. Complete registration — send standard WebAuthn credential response
    const credentialIdB64 = base64urlEncode(credentialIdBytes);
    let completePath = `/fido2/register/complete?challenge=${encodeURIComponent(options.challenge)}`;
    if (opts?.f5) completePath += '&f5=1';
    if (relay && sessionRelay) {
        completePath +=
            `&session_id=${encodeURIComponent(relay.sessionId)}` +
            `&enc_pub=${encodeURIComponent(relay.encPub)}` +
            `&sdk_pub=${encodeURIComponent(relay.sdkPub)}` +
            `&nonce=${encodeURIComponent(sessionRelay.nonce)}` +
            `&quote_hash=${encodeURIComponent(sessionRelay.quoteHash)}`;
    }
    const completeResp = await fido2Fetch<CompleteResponse>(
        origin,
        completePath,
        {
            id: credentialIdB64,
            rawId: credentialIdB64,
            type: 'public-key',
            response: {
                clientDataJSON: clientDataB64,
                attestationObject: base64urlEncode(attestationObject),
            },
        }
    );

    return {
        sessionToken: completeResp.sessionToken || '',
        host: reached(origin).host,
        rpId: options.rp.id,
        credentialId: credentialIdB64,
        userHandle: options.user.id,
        userName: options.user.name,
        serverRpId: options.rp.id,
        userId: completeResp.userId,
        subject: completeResp.subject,
        recoveryPhrase: completeResp.recoveryPhrase,
        sessionRelay: relay,
    };
}

/**
 * Authenticate with an existing FIDO2 credential.
 *
 * @param origin  The server origin (hostname or hostname:port).
 * @param keyAlias  The hardware key alias.
 * @param credentialId  The credential ID to authenticate with.
 * @param browserSessionId  Session ID to relay the session token to the browser.
 * @param rpId  The RP ID to use for rpIdHash (from registration). Falls back to origin hostname.
 * @returns The session token for the browser.
 */
export async function authenticate(
    origin: string,
    keyAlias: string,
    credentialId: string,
    browserSessionId: string,
    rpId?: string,
    sessionRelay?: { sdkPub: string; appHost: string; quoteHash: string; nonce: string },
    /** A device sign-in's binding (privasys-device-signin/v1): the challenge the passkey signs. */
    deviceBinding?: string,
    /** A sign-in that presents verifier credentials: f5=1 on complete. */
    f5?: boolean,
): Promise<{ sessionToken: string; host: string; rpId: string; userId?: string; subject?: string; sessionRelay?: SessionRelayBinding }> {
    // 0. Optional: bootstrap a browser→enclave session over the same
    //    RA-TLS connection. Wallet posts the SDK's ephemeral P-256
    //    public key (SEC1 uncompressed, base64url) and gets back the
    //    server's pub + session id. We then derive a binding challenge
    //    over (nonce, sdk_pub, quote_hash, enc_pub, session_id) — the
    //    IdP recomputes and rejects on mismatch, so the issued JWT is
    //    cryptographic proof that the wallet attested those values.
    //
    //    The bootstrap call MUST go to the enclave app (`appHost`), NOT
    //    the IdP `origin`: only the enclave runs the sealed-CBOR
    //    middleware. The IdP `origin` is the privasys.id host that
    //    serves the FIDO2 ceremony.
    let relay: SessionRelayBinding | undefined;
    let bindingChallengeB64: string | undefined;
    if (sessionRelay?.sdkPub) {
        if (!sessionRelay.appHost) {
            throw new Error('session-relay flow requires appHost');
        }
        const bs = await fido2Fetch<{ session_id: string; enc_pub: string; expires_at: number }>(
            sessionRelay.appHost,
            '/__privasys/session-bootstrap',
            { sdk_pub: sessionRelay.sdkPub },
        );
        relay = {
            sessionId: bs.session_id,
            encPub: bs.enc_pub,
            sdkPub: sessionRelay.sdkPub,
            expiresAt: bs.expires_at,
        };
        const binding = computeSessionRelayBinding(
            sessionRelay.nonce,
            sessionRelay.sdkPub,
            sessionRelay.quoteHash,
            relay.encPub,
            relay.sessionId,
        );
        bindingChallengeB64 = base64urlEncode(binding);
    } else if (deviceBinding) {
        bindingChallengeB64 = deviceBinding;
    }

    // 1. Begin authentication. When in the session-relay flow we hand the
    //    pre-computed binding to the IdP so it returns it as the
    //    WebAuthn challenge to sign.
    let beginPath = `/fido2/authenticate/begin?session_id=${encodeURIComponent(browserSessionId)}`;
    if (bindingChallengeB64) {
        beginPath += `&binding_challenge=${encodeURIComponent(bindingChallengeB64)}`;
    }
    const beginResp = await fido2Fetch<CredentialAssertionOptions>(
        origin,
        beginPath,
        {
            credentialId,
        }
    );
    const options = beginResp.publicKey;
    if (bindingChallengeB64 && options.challenge !== bindingChallengeB64) {
        throw new Error('FIDO2 server returned a challenge that does not match the requested binding');
    }

    // 2. Build clientDataJSON
    const clientData = JSON.stringify({
        type: 'webauthn.get',
        challenge: options.challenge,
        origin: `https://${origin}`,
        crossOrigin: false
    });
    const clientDataBytes = new TextEncoder().encode(clientData);
    const clientDataB64 = base64urlEncode(clientDataBytes);

    // 3. Build authenticatorData (simpler — no attested credential data)
    const effectiveRpId = rpId || origin.split(':')[0];
    const rpIdHash = sha256(new TextEncoder().encode(effectiveRpId));
    const flags = new Uint8Array([0x05]); // UP | UV
    const signCount = new Uint8Array([0, 0, 0, 0]); // platform authenticator: always 0

    const authData = concat([rpIdHash, flags, signCount]);
    const authDataB64 = base64urlEncode(authData);

    // 4. Sign: authData || SHA-256(clientDataJSON) per WebAuthn spec
    const clientDataHash = sha256(clientDataBytes);
    const signedData = concat([authData, clientDataHash]);
    const signedDataB64 = base64urlEncode(signedData);
    await gateAndroidSignature('Confirm sign-in');
    const sigResult = await NativeKeys.sign(keyAlias, signedDataB64);

    // 5. Complete authentication — send standard WebAuthn assertion response
    let completePath = `/fido2/authenticate/complete?challenge=${encodeURIComponent(options.challenge)}`;
    const authTag = await deviceTagAt(origin, await userIdOfCredential(credentialId));
    if (authTag) completePath += `&device_tag=${encodeURIComponent(authTag)}`;
    if (f5) completePath += '&f5=1';
    if (relay && sessionRelay) {
        completePath +=
            `&session_id=${encodeURIComponent(relay.sessionId)}` +
            `&enc_pub=${encodeURIComponent(relay.encPub)}` +
            `&sdk_pub=${encodeURIComponent(relay.sdkPub)}` +
            `&nonce=${encodeURIComponent(sessionRelay.nonce)}` +
            `&quote_hash=${encodeURIComponent(sessionRelay.quoteHash)}`;
    }
    const completeResp = await fido2Fetch<CompleteResponse>(
        origin,
        completePath,
        {
            id: credentialId,
            rawId: credentialId,
            type: 'public-key',
            response: {
                clientDataJSON: clientDataB64,
                authenticatorData: authDataB64,
                signature: sigResult.signature,
            },
        }
    );

    return {
        sessionToken: completeResp.sessionToken || '',
        host: reached(origin).host,
        rpId: effectiveRpId,
        userId: completeResp.userId,
        subject: completeResp.subject,
        sessionRelay: relay,
    };
}

/**
 * Sign an approval: the WebAuthn assertion over a challenge the IdP already
 * issued, where the challenge is the binding of the operation approved (for a
 * vault operation, options.challenge IS the vault_op). Returns the assertion
 * body to POST to the matching /complete route.
 *
 * Unlike authenticate(), this does NOT call /begin: whoever began the operation
 * drove begin and the wallet fetched the resulting options, so the wallet signs
 * the identical challenge. The signing key is biometric-gated natively in
 * NativeKeys.sign. `origin` is the IdP host (privasys.id).
 */
export async function signBoundApproval(
    origin: string,
    keyAlias: string,
    credentialId: string,
    options: { challenge: string; rpId?: string; allowCredentials?: Array<{ type: string; id: string }> },
): Promise<{ id: string; rawId: string; type: string; response: { clientDataJSON: string; authenticatorData: string; signature: string } }> {
    const clientData = JSON.stringify({
        type: 'webauthn.get',
        challenge: options.challenge,
        origin: `https://${origin}`,
        crossOrigin: false,
    });
    const clientDataBytes = new TextEncoder().encode(clientData);
    const clientDataB64 = base64urlEncode(clientDataBytes);

    const effectiveRpId = options.rpId || origin.split(':')[0];
    const rpIdHash = sha256(new TextEncoder().encode(effectiveRpId));
    const flags = new Uint8Array([0x05]); // UP | UV
    const signCount = new Uint8Array([0, 0, 0, 0]);
    const authData = concat([rpIdHash, flags, signCount]);
    const authDataB64 = base64urlEncode(authData);

    const clientDataHash = sha256(clientDataBytes);
    const signedData = concat([authData, clientDataHash]);
    const sigResult = await NativeKeys.sign(keyAlias, base64urlEncode(signedData));

    return {
        id: credentialId,
        rawId: credentialId,
        type: 'public-key',
        response: {
            clientDataJSON: clientDataB64,
            authenticatorData: authDataB64,
            signature: sigResult.signature,
        },
    };
}

/** Result of a session-relay bootstrap, returned from authenticate() when
 *  the caller requested `mode:"session-relay"`. */
export interface SessionRelayBinding {
    sessionId: string;
    /** Server P-256 SEC1 uncompressed pubkey, base64url. */
    encPub: string;
    /** Echo of the SDK pubkey supplied by the caller, base64url. */
    sdkPub: string;
    expiresAt: number;
}

/**
 * Bootstrap a sealed session against an additional enclave host (multi-app
 * attestation), with the same `sdkPub` the primary ceremony used. Returns the
 * enclave's `enc_pub` so the caller can mint an EncAuth voucher for this host.
 *
 * This does NOT verify the enclave — the caller MUST attest `host` (RA-TLS + AS)
 * first; bootstrap only establishes the ECDH half against an already-trusted
 * enclave.
 */
export async function bootstrapHost(host: string, sdkPub: string): Promise<SessionRelayBinding> {
    if (!host || !sdkPub) throw new Error('bootstrapHost requires host and sdkPub');
    const bs = await fido2Fetch<{ session_id: string; enc_pub: string; expires_at: number }>(
        host,
        '/__privasys/session-bootstrap',
        { sdk_pub: sdkPub },
    );
    return { sessionId: bs.session_id, encPub: bs.enc_pub, sdkPub, expiresAt: bs.expires_at };
}

// ── Internal helpers ────────────────────────────────────────────────────

function concat(arrays: Uint8Array[]): Uint8Array {
    let totalLen = 0;
    for (const a of arrays) totalLen += a.length;
    const result = new Uint8Array(totalLen);
    let offset = 0;
    for (const a of arrays) {
        result.set(a, offset);
        offset += a.length;
    }
    return result;
}

/**
 * Compute the session-relay WebAuthn challenge binding per §3.3 of the
 * design. Mirrors the IdP's `computeSessionRelayBinding` in
 * `internal/fido2/handler.go`.
 *
 * Inputs are accepted as the same encodings the IdP query params carry:
 * - nonce, sdkPub, encPub, sessionId: base64url (no padding required;
 *   sessionId is base64url because that is what the enclave manager's
 *   session-bootstrap endpoint emits on the wire)
 * - quoteHash: hex
 */
function computeSessionRelayBinding(
    nonceB64: string,
    sdkPubB64: string,
    quoteHashHex: string,
    encPubB64: string,
    sessionIdB64: string,
): Uint8Array {
    const nonce = base64urlDecode(nonceB64);
    const sdkPub = base64urlDecode(sdkPubB64);
    const quoteHash = hexToBytes(quoteHashHex);
    const encPub = base64urlDecode(encPubB64);
    const sessionId = base64urlDecode(sessionIdB64);
    const domain = new TextEncoder().encode('privasys-session-relay/v1');
    return sha256(concat([domain, nonce, sdkPub, quoteHash, encPub, sessionId]));
}

/** Build a COSE_Key for P-256 (ES256). */
function buildCoseKey(x: Uint8Array, y: Uint8Array): Uint8Array {
    // CBOR map with 5 entries:
    // 1 (kty) => 2 (EC2)
    // 3 (alg) => -7 (ES256)
    // -1 (crv) => 1 (P-256)
    // -2 (x) => bstr
    // -3 (y) => bstr
    const parts: number[] = [];

    // Map(5)
    parts.push(0xa5);

    // 1 => 2
    parts.push(0x01, 0x02);
    // 3 => -7 (encoded as 0x26)
    parts.push(0x03, 0x26);
    // -1 => 1 (encoded as 0x20 for -1)
    parts.push(0x20, 0x01);
    // -2 => bstr(32)
    parts.push(0x21, 0x58, 0x20);
    const xArr = Array.from(x);
    parts.push(...xArr);
    // -3 => bstr(32)
    parts.push(0x22, 0x58, 0x20);
    const yArr = Array.from(y);
    parts.push(...yArr);

    return new Uint8Array(parts);
}
