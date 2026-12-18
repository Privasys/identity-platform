// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Auth broker WebSocket client.
 *
 * Connects to the auth broker relay to exchange session tokens with
 * the browser. The broker is a stateless relay — messages are forwarded
 * verbatim between paired WebSocket connections sharing a session ID.
 */

/** The socket the relay is reached on: on iOS, URLSession's (TLS 1.3, which
 *  the relay requires and React Native's iOS WebSocket cannot do); elsewhere,
 *  or where the native module has none, React Native's. */
function openSocket(url: string): Pick<WebSocket, 'send' | 'close'> & {
    onopen: (() => void) | null;
    onmessage: ((event: { data: unknown }) => void) | null;
    onerror: (() => void) | null;
    onclose: (() => void) | null;
} {
    try {
        // Loaded here, so this module stays importable without the native module.
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { openNativeWebSocket } = require('../../modules/native-ratls/src/websocket') as typeof import('../../modules/native-ratls/src/websocket');
        const native = openNativeWebSocket(url);
        if (native) return native as unknown as ReturnType<typeof openSocket>;
    } catch {
        /* no native WebSocket here */
    }
    return new WebSocket(url) as never;
}

export interface BrokerMessage {
    type: string;
    payload?: Record<string, unknown>;
}

export interface BrokerConnection {
    send: (msg: BrokerMessage) => void;
    close: () => void;
}

/**
 * Connect to the auth broker and relay a session token to the browser.
 *
 * @param brokerUrl  WebSocket URL for the relay (e.g. wss://relay.privasys.org).
 * @param sessionId  Session ID shared with the browser (from QR or push).
 * @param sessionToken  What the page gets as its session (sessionForBrowser).
 * @param pushToken  Expo push token for future auth requests.
 * @param attributes  Optional profile attributes resolved from the wallet's local store.
 * @param sessionRelay  Optional sealed-transport binding {sessionId, encPub, expiresAt}
 *                      from `/__privasys/session-bootstrap`. When set, the SDK
 *                      iframe completes the ECDH handshake and instantiates a
 *                      `PrivasysSession` for sealed CBOR-AES-GCM requests.
 * @param deviceLabel  This phone's name in the wallet (the model unless the
 *                      holder renamed it). The sign-in gate keeps it in the
 *                      browser beside the push token, to name this phone when
 *                      the browser knows several. Never the OS device name,
 *                      which is often the owner's own name.
 * @param reachHandle  privasys.id's handle for this identity and site
 *                      (services/notified-sign-in): the browser reaches every
 *                      phone of the identity with it, and prefers it to the
 *                      push token, which still goes for older frames.
 */
export function relaySessionToken(
    brokerUrl: string,
    sessionId: string,
    sessionToken: string,
    pushToken: string | null,
    attributes?: Record<string, string>,
    sessionRelay?: { sessionId: string; encPub: string; expiresAt?: number },
    deviceLabel?: string,
    reachHandle?: string | null,
): Promise<void> {
    return new Promise((resolve, reject) => {
        let settled = false;

        const timeout = setTimeout(() => {
            if (!settled) {
                settled = true;
                reject(new Error('Broker relay timed out'));
            }
            ws.close();
        }, 15_000);

        const wsUrl = `${brokerUrl}?session=${encodeURIComponent(sessionId)}&role=wallet`;
        const ws = openSocket(wsUrl);

        const sendResult = () => {
            if (settled) return;
            const msg: Record<string, unknown> = {
                type: 'auth-result',
                sessionToken,
                pushToken,
            };
            if (attributes) {
                msg.attributes = attributes;
            }
            if (sessionRelay) {
                msg.sessionRelay = sessionRelay;
            }
            if (reachHandle) {
                msg.reachHandle = reachHandle;
            }
            const label = deviceLabel?.trim().slice(0, 80);
            if (label) {
                msg.deviceLabel = label;
            }
            ws.send(JSON.stringify(msg));
            settled = true;
            clearTimeout(timeout);
            ws.close();
            resolve();
        };

        ws.onopen = () => {
            // Send immediately — in the normal QR flow the browser is
            // already connected, and the hub will forward the message.
            // The hub only notifies the *other* peer on join, so the
            // wallet never receives a trigger in the browser-first case.
            sendResult();
        };

        ws.onmessage = (event) => {
            try {
                const data: BrokerMessage =
                    typeof event.data === 'string' ? JSON.parse(event.data) : {};

                if (data.type === 'browser-waiting') {
                    // Wallet connected first (push flow) and browser just
                    // arrived — send the token now.
                    sendResult();
                }
            } catch {
                // Ignore non-JSON messages
            }
        };

        ws.onerror = () => {
            clearTimeout(timeout);
            if (!settled) {
                settled = true;
                reject(new Error('Broker WebSocket error'));
            }
        };

        ws.onclose = () => {
            clearTimeout(timeout);
            if (!settled) {
                settled = true;
                // Resolve on clean close (broker may close after relay)
                resolve();
            }
        };
    });
}

