// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * Confirms a provider sign-in (Google, Microsoft, ...) with a one-time value.
 * The identity provider's callback page gives the value to this frame, and
 * the frame presents it for its own sign-in, then answers the callback page.
 */
export function releaseProviderSignIn(idpBase: string, sessionId: string): () => void {
    const self = globalThis.location.origin;
    const onMessage = (ev: MessageEvent): void => {
        const d = ev.data;
        if (ev.origin !== self || d?.type !== 'privasys:sign-in-release' || d.session !== sessionId || typeof d.secret !== 'string') return;
        const secret = d.secret;
        const release = (): Promise<boolean> => fetch(`${idpBase}/session/release`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ session_id: sessionId, secret }),
        }).then((r) => r.ok);
        // The same secret may be presented again: a lost answer is asked for once more.
        void release().catch(release).catch(() => false).then((ok) => {
            (ev.source as Window | null)?.postMessage({ type: 'privasys:sign-in-released', session: sessionId, ok }, self);
        });
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
}
