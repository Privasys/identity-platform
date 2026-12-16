// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One thing an app sent for an answer (a form, an approval): the message, the
 * check that the app sent it, and the answer under way. Shared by both screens.
 *
 * A confirmed result counts only for the content it was confirmed for. The
 * list is refreshed while the screen is open, and privasys.id could return
 * other content under the same message id: the result is then dropped in the
 * same render, before any of the new content is drawn, and the check runs
 * again. A refresh that changes nothing runs nothing.
 *
 * While an answer is under way the screen shows what the holder tapped on,
 * whatever the list says meanwhile.
 */

import { useEffect, useState } from 'react';

import { AnswerError, removedWhenRefused, type AnswerFailure, type ConfirmedItem, type ConfirmedSource } from '@/services/app-form-answer';
import { useAppMessagesStore, type WaitingAppMessage } from '@/stores/app-messages';

export type AnswerPhase =
    | { kind: 'checking' }
    | { kind: 'ready'; source: ConfirmedSource }
    | { kind: 'busy'; source: ConfirmedSource; action: string; message: WaitingAppMessage }
    // Carries what it shows: the message itself may already have been removed.
    | { kind: 'refused'; reason: AnswerFailure; app: string; invitation: boolean }
    // detail: the step and status that failed, so a report can name it.
    | { kind: 'failed'; source: ConfirmedSource; reason: AnswerFailure; detail?: string };

const CHECKING: AnswerPhase = { kind: 'checking' };

/** Everything of a message that is drawn or checked, the item by its digest. */
function contentOf(m: WaitingAppMessage, item: ConfirmedItem | undefined): string {
    return JSON.stringify([m.id, m.kind, m.appId, m.appSlug, m.platformHost, m.appHost, m.appName, item?.id, item?.digest]);
}

/** `item` and `confirm` are only read, never compared: they may be inline. */
export function useAnswerable<T extends ConfirmedItem>(args: {
    id: string | undefined;
    item: (m: WaitingAppMessage) => T | undefined;
    confirm: (item: T, app: { appId: string; appSlug?: string; platformHost?: string }) => Promise<ConfirmedSource>;
    /** What to call an app without a name. */
    unnamed: string;
}) {
    const { id, confirm, unnamed } = args;
    const listed = useAppMessagesStore((s) => s.messages.find((m) => m.id === id));
    const refresh = useAppMessagesStore((s) => s.refresh);
    const forget = useAppMessagesStore((s) => s.forget);
    const dismiss = useAppMessagesStore((s) => s.dismiss);
    const [looked, setLooked] = useState(false);
    // The phase, and the content it is about.
    const [state, setState] = useState<{ content: string; phase: AnswerPhase }>({ content: '', phase: CHECKING });

    const listedItem = listed && args.item(listed);
    const content = listed ? contentOf(listed, listedItem) : undefined;
    const held = state.phase.kind === 'busy' || (!listed && state.phase.kind === 'refused');
    const phase = held || state.content === content ? state.phase : CHECKING;
    const message = phase.kind === 'busy' ? phase.message : listed;
    const item = message && args.item(message);
    const app = message?.appName || message?.appSlug || unnamed;

    // Opened from Access it is already listed; from a push it may not be yet,
    // so look once. Not once refused: one just removed must not be listed back.
    // A pushed copy with nothing this phone can show is looked up too: the
    // push may have come without its content (too large for a push), and the
    // listed copy carries it.
    const shown = !!message && !!item;
    useEffect(() => {
        if (shown || looked || phase.kind === 'refused') return;
        void refresh().finally(() => setLooked(true));
    }, [shown, looked, refresh, phase.kind]);

    // Establish that the app sent it before anything can be answered. `content`
    // stands for the message, whose object is new after every refresh.
    useEffect(() => {
        if (!listed || !listedItem || content === undefined || phase.kind !== 'checking') return;
        const refuse = (reason: AnswerFailure) =>
            setState({ content, phase: { kind: 'refused', reason, app, invitation: listed.kind === 'invitation' } });
        // Without an app id there is nothing to check it against.
        if (!listed.appId) {
            refuse('unverified');
            return;
        }
        let live = true;
        confirm(listedItem, { appId: listed.appId, appSlug: listed.appSlug, platformHost: listed.platformHost })
            .then((source) => live && setState({ content, phase: { kind: 'ready', source } }))
            .catch((e) => {
                if (!live) return;
                const reason = e instanceof AnswerError ? e.reason : 'unreachable';
                refuse(reason);
                if (removedWhenRefused(reason)) void dismiss(listed.id);
            });
        return () => {
            live = false;
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [content, phase.kind]);

    /**
     * Send an answer to what is on screen. Resolves with whether the app
     * accepted it; a failure is in `phase`.
     */
    const answer = async (
        action: string,
        send: (item: T, source: ConfirmedSource, messageId: string) => Promise<void>,
    ): Promise<boolean> => {
        if (!message || !item || content === undefined || (phase.kind !== 'ready' && phase.kind !== 'failed')) return false;
        const { source } = phase;
        setState({ content, phase: { kind: 'busy', source, action, message } });
        try {
            await send(item, source, message.id);
            forget(message.id);
            return true;
        } catch (e) {
            const reason = e instanceof AnswerError ? e.reason : 'unreachable';
            if (reason === 'gone') forget(message.id);
            // A cancelled biometric is not a failure worth a message: back to it.
            const detail = e instanceof Error ? e.message : String(e);
            if (reason !== 'cancelled') console.warn(`[ANSWER] failed (${reason}): ${detail}`);
            setState({ content, phase: reason === 'cancelled' ? { kind: 'ready', source } : { kind: 'failed', source, reason, detail } });
            return false;
        }
    };

    return {
        message,
        item,
        app,
        phase,
        /** Set only when the app confirmed exactly what `item` is. */
        source: phase.kind === 'ready' || phase.kind === 'busy' || phase.kind === 'failed' ? phase.source : undefined,
        /** The list was read and it is not there. */
        missing: !message && looked,
        /** Shown nothing yet, and the list is still to be read for it. */
        looking: !shown && !looked && phase.kind !== 'refused',
        retry: () => setState({ content: content ?? '', phase: CHECKING }),
        remove: () => {
            if (message) void dismiss(message.id);
        },
        answer,
    };
}
