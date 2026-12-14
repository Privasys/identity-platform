// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Sign-in requests this phone was pushed and the holder has not finished.
 *
 * A sign-in lived only on its own screen: when another push (a vault
 * approval) opened over it, the notification was the only way back. Access
 * lists these, the way it lists vault approvals, until the sign-in ends
 * (signed in, declined, refused or failed) or it is too old to answer.
 *
 * Not persisted: a sign-in is answered within minutes, and the notification
 * tray, swept when the wallet comes to the front, brings back any still there.
 */

import { create } from 'zustand';

import { signInExpiresAt } from '@/services/notification-dismiss';
import { appName } from '@/utils/app-name';
import { appNameOrHost } from '@/utils/hidden-chars';

type Data = Record<string, unknown> | null | undefined;

export interface PendingSignIn {
    /** The request's id: its session id. */
    id: string;
    /** The sign-in payload the connect screen reads. */
    payload: string;
    /** The app as Access names it: the pushed name, or its host. */
    appLabel: string;
    /** When the push was sent or received, in milliseconds. */
    at: number;
    /** When the sign-in expires, in milliseconds: as the app that asked chose. */
    expiresAt: number;
}

interface PendingSignInsState {
    pending: PendingSignIn[];
    /** A sign-in push arrived, was tapped or is in the tray, with the payload it opens. */
    remember: (data: Data, payload: string | null, at?: number) => string | null;
    /** The sign-in with this id ended. */
    forget: (id: string) => void;
    clearAll: () => void;
}

const text = (v: unknown): string => (typeof v === 'string' ? v : '');

/** The request's id, as a pushed sign-in or session extension carries it. */
export function signInRequestId(data: Data): string | null {
    const type = text(data?.type);
    if (type === 'auth-request') return text(data?.sessionId) || null;
    if (type === 'voucher-request') return text(data?.sid) || null;
    return null;
}

/** The sign-ins still worth showing at `now`, newest first. */
export function liveSignIns(pending: readonly PendingSignIn[], now = Date.now()): PendingSignIn[] {
    return pending.filter((p) => now <= p.expiresAt).sort((a, b) => b.at - a.at);
}

export const usePendingSignInsStore = create<PendingSignInsState>((set) => ({
    pending: [],

    remember: (data, payload, at = Date.now()) => {
        const id = signInRequestId(data);
        if (!id || !payload) return null;
        const host = text(data?.appHost) || text(data?.rpId);
        const appLabel = appNameOrHost(text(data?.appName), host) || appName(host);
        set((s) => ({
            pending: [
                ...s.pending.filter((p) => p.id !== id),
                { id, payload, appLabel, at: at < 1e12 ? at * 1000 : at, expiresAt: signInExpiresAt(data, at) },
            ],
        }));
        return id;
    },

    forget: (id) => set((s) => ({ pending: s.pending.filter((p) => p.id !== id) })),

    clearAll: () => set({ pending: [] }),
}));
