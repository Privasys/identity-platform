// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The version of the messages between a page's client and the sign-in frame.
 *
 * A page may keep its own copy of the client (an app shipped as an image
 * does), while the frame on privasys.id moves on. Within one major version
 * the frame's path (/auth/v1/) stays, so the two must tell each other when
 * they no longer fit, instead of failing in ways nobody can trace. The frame
 * states, in its ready message, the protocol it speaks and the oldest client
 * it still serves; the client checks both against its own.
 *
 * Raise FRAME_PROTOCOL with any change to the messages. Raise
 * MIN_CLIENT_PROTOCOL only when the frame stops serving older clients, and
 * MIN_FRAME_PROTOCOL only when this client needs something an older frame
 * lacks; say so in the release notes either way.
 */

/** What this build speaks. */
export const FRAME_PROTOCOL = 3;
/** The first protocol whose frame enforces a page's `requireSealedHeaders`. */
export const SEALED_HEADERS_PROTOCOL = 3;
/** The oldest client protocol a frame of this build serves. */
export const MIN_CLIENT_PROTOCOL = 1;
/** The oldest frame protocol a client of this build works with. */
export const MIN_FRAME_PROTOCOL = 1;

/** What the frame says in its ready message. */
export function readyMessage(): Record<string, unknown> {
    return { type: 'privasys:ready', protocol: FRAME_PROTOCOL, minClient: MIN_CLIENT_PROTOCOL };
}

/** This page's copy of the SDK is too old for the frame, or the frame for it. */
export class SdkVersionError extends Error {
    readonly side: 'client' | 'frame';
    constructor(side: 'client' | 'frame', message: string) {
        super(message);
        this.name = 'SdkVersionError';
        this.side = side;
    }
}

/**
 * Check a frame's ready message against this client. Returns an error when
 * they cannot work together, and warns (once per page) when this client is
 * older than the frame but still served. A frame that states nothing
 * predates the check and is taken as compatible.
 */
export function checkFrame(ready: Record<string, unknown>, where: string, client = FRAME_PROTOCOL, minFrame = MIN_FRAME_PROTOCOL): SdkVersionError | null {
    const protocol = ready.protocol;
    const minClient = ready.minClient;
    if (typeof protocol !== 'number') return null;
    if (typeof minClient === 'number' && client < minClient) {
        return new SdkVersionError('client',
            `This page's copy of the Privasys Auth SDK (protocol ${client}) is too old for the sign-in frame at ${where} ` +
            `(it serves protocol ${minClient} and later). Update it: load https://privasys.id/auth/v1/privasys-auth-client.iife.js, ` +
            'or upgrade @privasys/auth, and ship the new copy.');
    }
    if (protocol < minFrame) {
        return new SdkVersionError('frame',
            `The sign-in frame at ${where} (protocol ${protocol}) is older than this copy of the Privasys Auth SDK needs ` +
            `(protocol ${minFrame}). Check the frame path, or use the SDK that matches the frame.`);
    }
    if (client < protocol && !warned) {
        warned = true;
        console.warn(`[privasys] This page's copy of the Privasys Auth SDK (protocol ${client}) is older than the sign-in frame (protocol ${protocol}). ` +
            'It still works; update the copy before the frame stops serving it.');
    }
    return null;
}

let warned = false;
