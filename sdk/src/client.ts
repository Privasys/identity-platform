// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

import type { AuthConfig, AuthEvents, AuthResult, AuthState, AttestationInfo, SessionRelayBinding } from './types';
import { generateQRPayload } from './qr';
import { cleanDeviceLabel } from './session';
import { isNotifyHandle, isReachHandle, isRelayToken } from './reach-handle';

const DEFAULT_TIMEOUT = 120_000;

/** The push's expiresIn for a wait of timeoutMs: whole seconds, at most the
 *  broker's 15 minutes. Undefined when the wait has no usable length, and the
 *  wallet then uses its own default. */
export function pushExpiresIn(timeoutMs: number): number | undefined {
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return undefined;
    return Math.min(900, Math.ceil(timeoutMs / 1000));
}

/** A relay connection that was open and dropped. The wallet may still answer
 *  the identity provider directly. */
export class RelayLostError extends Error {}

/**
 * Main client for Privasys Wallet authentication from a browser.
 *
 * Usage:
 * ```ts
 * const auth = new PrivasysAuth({
 *   rpId: 'myapp.apps.privasys.org',
 *   brokerUrl: 'wss://relay.privasys.org',
 * });
 *
 * const { sessionId, payload } = await auth.createQR();
 * // render `payload` as a QR code
 *
 * const result = await auth.waitForResult(sessionId);
 * ```
 */
export class PrivasysAuth {
    readonly config: AuthConfig;
    private events: AuthEvents;
    private activeConnections = new Map<string, WebSocket>();

    constructor(config: AuthConfig, events: AuthEvents = {}) {
        this.config = {
            attestation: 'required',
            timeout: DEFAULT_TIMEOUT,
            ...config,
        };
        this.events = events;
    }

    /**
     * Generate a QR payload for the wallet to scan.
     * Returns the sessionId and the JSON payload string to encode in the QR.
     *
     * Pass `sessionRelay` to opt into the sealed-CBOR transport flow: the
     * QR carries `mode: 'session-relay'` plus the SDK pubkey and app host
     * so the wallet bootstraps a sealed session against the enclave during
     * the FIDO2 ceremony.
     */
    async createQR(
        sessionId?: string,
        sessionRelay?: { sdkPub: string; appHost: string; extraAppHosts?: string[]; nonce?: string; spend?: { cap?: number } },
    ): Promise<{ sessionId: string; payload: string; descriptorHash: string; descriptorPublished: Promise<void> }> {
        return generateQRPayload({
            rpId: this.config.rpId,
            idpOrigin: this.config.idpOrigin,
            brokerUrl: this.config.brokerUrl,
            sessionId,
            requestedAttributes: this.config.requestedAttributes,
            attributeRequirements: this.config.attributeRequirements,
            disclosureVouchers: this.config.disclosureVouchers,
            appName: this.config.appName,
            privacyPolicyUrl: this.config.privacyPolicyUrl,
            clientId: this.config.clientId,
            ...(sessionRelay
                ? {
                    mode: 'session-relay' as const,
                    sdkPub: sessionRelay.sdkPub,
                    appHost: sessionRelay.appHost,
                    extraAppHosts: sessionRelay.extraAppHosts,
                    nonce: sessionRelay.nonce,
                    spend: sessionRelay.spend,
                }
                : {}),
        });
    }

    /**
     * Connect to the broker and wait for the wallet to authenticate.
     * Resolves with the auth result or rejects on timeout/error.
     */
    waitForResult(sessionId: string): Promise<AuthResult> {
        return new Promise<AuthResult>((resolve, reject) => {
            const timeout = this.config.timeout ?? DEFAULT_TIMEOUT;

            // Build WebSocket URL
            const url = new URL(this.config.brokerUrl);
            url.searchParams.set('session', sessionId);
            url.searchParams.set('role', 'browser');
            const ws = new WebSocket(url.toString());

            this.activeConnections.set(sessionId, ws);
            this.setState('waiting-for-scan');

            const timer = setTimeout(() => {
                this.setState('timeout');
                this.cleanup(sessionId);
                reject(new Error('Authentication timed out'));
            }, timeout);

            let opened = false;
            const lost = (message: string): Error => opened ? new RelayLostError(message) : new Error(message);

            ws.onopen = () => {
                opened = true;
                // Connected to broker, waiting for wallet peer
                this.setState('waiting-for-scan');
            };

            ws.onmessage = (event: MessageEvent) => {
                try {
                    const msg = JSON.parse(typeof event.data === 'string' ? event.data : '{}');
                    this.handleMessage(sessionId, msg, resolve, reject, timer);
                } catch (err) {
                    // Ignore malformed messages
                }
            };

            ws.onerror = () => {
                clearTimeout(timer);
                this.setState('error');
                this.cleanup(sessionId);
                reject(lost('WebSocket connection failed'));
            };

            ws.onclose = (event: CloseEvent) => {
                clearTimeout(timer);
                this.cleanup(sessionId);
                // After an answer or a teardown this changes nothing: the
                // promise is settled, or its caller has moved on.
                if (event.code !== 1000) this.setState('error');
                reject(lost(`Connection closed (code ${event.code})`));
            };
        });
    }

    /**
     * For returning users: send a push notification via the broker
     * to the wallet, then wait for them to approve.
     *
     * `sessionRelay` MUST be forwarded so the push-driven flow
     * triggers the same sealed-CBOR bootstrap as a freshly-scanned
     * QR. Dropping it on the push path silently degrades returning
     * users to a vanilla passkey against `rpId` (the IdP), which has
     * no enclave measurements — the wallet then stores a `teeType:
     * 'none'` trust row that masquerades as the real enclave.
     */
    async notifyAndWait(
        pushToken: string,
        sessionId?: string,
        sessionRelay?: { sdkPub: string; appHost: string; extraAppHosts?: string[]; nonce?: string; spend?: { cap?: number } },
    ): Promise<AuthResult> {
        // Publish the descriptor even on the push path: Expo push data is
        // size-capped and the broker forwards a fixed field set, so the
        // attribute machinery (requestedAttributes, attributeRequirements,
        // paid-disclosure vouchers) travels via the relay descriptor on BOTH
        // paths. The push carries only the descriptor hash; the wallet
        // fetches and pin-verifies the descriptor exactly as after a QR scan.
        const qr = await this.createQR(sessionId, sessionRelay);
        const sid = qr.sessionId;
        // Make sure the descriptor is on the relay before the push lands —
        // the wallet fetches it by hash as soon as the notification opens.
        await qr.descriptorPublished;

        const request = {
            sessionId: sid,
            rpId: this.config.rpId,
            appName: this.config.appName,
            origin: this.config.idpOrigin ?? 'privasys.id',
            brokerUrl: this.config.brokerUrl,
            ...(this.config.clientId ? { clientId: this.config.clientId } : {}),
            // How long this page waits for the answer, so the wallet
            // keeps the request that long and no longer. The broker
            // dates it on its own clock.
            expiresIn: pushExpiresIn(this.config.timeout ?? DEFAULT_TIMEOUT),
            // Pin for the relay-published descriptor: the wallet GETs
            // /connect/<sessionId> and hash-verifies it, giving the push
            // path the same attribute/voucher payload as a QR scan
            // (Expo push data is size-capped, so it can't ride inline).
            descriptorHash: qr.descriptorHash,
            ...(sessionRelay
                ? {
                    mode: 'session-relay' as const,
                    sdkPub: sessionRelay.sdkPub,
                    appHost: sessionRelay.appHost,
                    ...(sessionRelay.extraAppHosts?.length
                        ? { extraAppHosts: sessionRelay.extraAppHosts }
                        : {}),
                    nonce: sessionRelay.nonce,
                    spend: sessionRelay.spend,
                }
                : {}),
        };

        // A reach handle: privasys.id notifies every phone of the identity
        // it names, sealed per phone, and serves these fields only to one
        // of them. It answers the same whatever the handle, so nothing here
        // says whether a phone was reached: the page waits as for any push.
        if (isNotifyHandle(pushToken)) {
            if (!this.config.notifyUrl) throw new Error("Push notification failed: no notify endpoint for a reach handle");
            const resp = await fetch(this.config.notifyUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ session_id: sid, handle: pushToken, relay: relayFields(request) }),
            });
            if (!resp.ok) {
                throw new Error(`Push notification failed: ${resp.status}`);
            }
            return this.waitForResult(sid);
        }

        // A phone's push token: the relay's /notify. Nothing else goes there.
        if (!isRelayToken(pushToken)) throw new Error('Push notification failed: not a phone token');
        const brokerBase = this.config.brokerUrl
            .replace('wss://', 'https://')
            .replace('ws://', 'http://')
            .replace(/\/relay\/?$/, '');

        const resp = await fetch(`${brokerBase}/notify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pushToken, ...request }),
        });

        if (!resp.ok) {
            const body = await resp.text();
            throw new Error(`Push notification failed: ${body}`);
        }

        return this.waitForResult(sid);
    }

    /** Cancel an in-progress authentication. */
    cancel(sessionId: string): void {
        this.cleanup(sessionId);
        this.setState('idle');
    }

    /** Cancel all active connections. */
    destroy(): void {
        for (const id of this.activeConnections.keys()) {
            this.cleanup(id);
        }
        this.setState('idle');
    }


    /** Update the event handlers. */
    on(events: Partial<AuthEvents>): void {
        this.events = { ...this.events, ...events };
    }

    // ---- internals ----

    private handleMessage(
        sessionId: string,
        msg: Record<string, unknown>,
        resolve: (result: AuthResult) => void,
        reject: (err: Error) => void,
        timer: ReturnType<typeof setTimeout>,
    ): void {
        switch (msg.type) {
            case 'peer-joined':
            case 'wallet-waiting':
                this.setState('wallet-connected');
                break;

            case 'auth-result': {
                clearTimeout(timer);
                this.setState('complete');

                const result: AuthResult = {
                    sessionToken: msg.sessionToken as string,
                    sessionId,
                    attestation: msg.attestation as AttestationInfo | undefined,
                    // A reach handle from privasys.id when the wallet has
                    // one; else the phone's own push token.
                    pushToken: (isReachHandle(msg.reachHandle) ? msg.reachHandle : undefined)
                        || (msg.pushToken as string | undefined) || undefined,
                    ...(isRelayToken(msg.pushToken) ? { approvalToken: msg.pushToken } : {}),
                    deviceLabel: cleanDeviceLabel(msg.deviceLabel),
                    attributes: (msg.attributes as Record<string, string> | undefined) || undefined,
                    sessionRelay: (msg.sessionRelay as SessionRelayBinding | undefined) || undefined,
                };

                this.events.onAuthenticated?.(result);
                this.cleanup(sessionId);
                resolve(result);
                break;
            }

            case 'auth-error': {
                clearTimeout(timer);
                this.setState('error');
                this.cleanup(sessionId);
                const err = new Error((msg.message as string) ?? 'Authentication failed');
                this.events.onError?.(err);
                reject(err);
                break;
            }

            case 'authenticating':
                this.setState('authenticating');
                break;
        }
    }

    private setState(state: AuthState): void {
        this.events.onStateChange?.(state);
    }


    private cleanup(sessionId: string): void {
        const ws = this.activeConnections.get(sessionId);
        if (ws) {
            if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
                ws.close(1000);
            }
            this.activeConnections.delete(sessionId);
        }
    }
}

/**
 * The fields the relay push carried, as privasys.id keeps them for the
 * notified phone: strings only, the others encoded as JSON, absent ones
 * left out. `expiresIn` becomes `expiresAt` (unix seconds), as the relay
 * dated it. The app name is not sent: the wallet shows the client's
 * registered name.
 */
export function relayFields(request: Record<string, unknown>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(request)) {
        if (v === undefined || v === null || k === 'appName' || k === 'expiresIn') continue;
        out[k] = typeof v === 'string' ? v : JSON.stringify(v);
    }
    if (typeof request.expiresIn === 'number') {
        out.expiresAt = String(Math.floor(Date.now() / 1000) + request.expiresIn);
    }
    return out;
}
