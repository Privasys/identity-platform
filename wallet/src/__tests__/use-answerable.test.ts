// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('../services/app-form-answer', () => {
    class AnswerError extends Error {
        reason: string;
        constructor(why: string) {
            super(why);
            this.reason = why;
        }
    }
    return { AnswerError, removedWhenRefused: (r: string) => r === 'not-confirmed' || r === 'not-the-app' };
});
jest.mock('../stores/app-messages', () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { create } = require('zustand');
    const useAppMessagesStore = create((set: (f: (s: { messages: { id: string }[] }) => object) => void) => ({
        messages: [],
        refresh: jest.fn(async () => {}),
        forget: (id: string) => set((s) => ({ messages: s.messages.filter((m) => m.id !== id) })),
        dismiss: jest.fn(async (id: string) => set((s) => ({ messages: s.messages.filter((m) => m.id !== id) }))),
    }));
    return { useAppMessagesStore };
});

import { createElement } from 'react';
import { act, create, type ReactTestRenderer } from 'react-test-renderer';

import { useAnswerable } from '../hooks/useAnswerable';
import { AnswerError, type ConfirmedItem, type ConfirmedSource } from '../services/app-form-answer';
import { useAppMessagesStore, type WaitingAppMessage } from '../stores/app-messages';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

type Shown = ReturnType<typeof useAnswerable<ConfirmedItem>>;

const FIRST = { id: 'req_1', digest: 'aa' };
const SWAPPED = { id: 'req_1', digest: 'bb' };
const message = (form: ConfirmedItem, over: Partial<WaitingAppMessage> = {}) =>
    ({
        id: 'm1', type: 'app-form', kind: 'request', presented: [], createdAt: 1, form,
        appId: 'app-1', appName: 'Register', appSlug: 'register', platformHost: 'register.apps.privasys.org', ...over,
    }) as unknown as WaitingAppMessage;
const list = (...messages: WaitingAppMessage[]) => act(async () => useAppMessagesStore.setState({ messages }));

/** Checks in the order they were started, to settle by hand. */
let checks: { item: ConfirmedItem; pass: () => Promise<void>; fail: (e: Error) => Promise<void> }[];
/** What every single render returned. */
let renders: Shown[];
let mounted: ReactTestRenderer;
const now = () => renders[renders.length - 1];

const confirm = (item: ConfirmedItem, app: { appId: string; platformHost?: string }) =>
    new Promise<ConfirmedSource>((resolve, reject) => {
        checks.push({
            item,
            pass: () => act(async () => resolve({ appId: app.appId, item, host: app.platformHost } as ConfirmedSource)),
            fail: (e) => act(async () => reject(e)),
        });
    });

function Probe() {
    renders.push(useAnswerable({ id: 'm1', item: (m) => m.form as ConfirmedItem | undefined, confirm, unnamed: 'An app' }));
    return null;
}

beforeEach(async () => {
    checks = [];
    renders = [];
    await list(message(FIRST));
    await act(async () => {
        mounted = create(createElement(Probe));
    });
});
afterEach(() => act(async () => mounted.unmount()));

it('offers nothing before the app confirmed it', async () => {
    expect(now().phase.kind).toBe('checking');
    expect(now().source).toBeUndefined();
    expect(await now().answer('approve', async () => {})).toBe(false);
    await checks[0].pass();
    expect(now().source?.item).toEqual(FIRST);
});

it('a refresh with equal content starts no check and changes nothing on screen', async () => {
    await list(message(FIRST));
    expect(checks).toHaveLength(1);
    await checks[0].pass();
    const before = renders.length;
    await list(message(FIRST));
    expect(checks).toHaveLength(1);
    expect(renders.slice(before).every((r) => r.phase.kind === 'ready')).toBe(true);
});

it.each([
    ['another digest', message(SWAPPED)],
    ['another app id', message(FIRST, { appId: 'app-2' })],
    ['another host', message(FIRST, { platformHost: 'other.apps.privasys.org' })],
    ['another short name', message(FIRST, { appSlug: 'other' })],
    ['another name', message(FIRST, { appName: 'Your bank' })],
    ['another link host', message(FIRST, { appHost: 'other.example' })],
])('%s under the same id is never shown as confirmed before its own check', async (_n, swapped) => {
    await checks[0].pass();
    const before = renders.length;
    await list(swapped);
    // Not even in the first render that has it.
    expect(renders.length).toBeGreaterThan(before);
    expect(renders.slice(before).every((r) => r.source === undefined && r.phase.kind === 'checking')).toBe(true);
    expect(checks).toHaveLength(2);
    await checks[1].pass();
    expect(now().source?.item).toEqual(swapped.form);
});

it('the result of a check that was running for other content is not used', async () => {
    await list(message(SWAPPED));
    await checks[0].pass();
    expect(now().source).toBeUndefined();
    await checks[1].pass();
    expect(now().source?.item).toEqual(SWAPPED);
});

it('an answer under way keeps to what was tapped on, and other content is checked afterwards', async () => {
    await checks[0].pass();
    let fail!: (e: Error) => void;
    const send = jest.fn((_i: ConfirmedItem, _s: ConfirmedSource, _id: string) => new Promise<void>((_r, reject) => (fail = reject)));
    let sent!: Promise<boolean>;
    await act(async () => {
        sent = now().answer('approve', send);
    });
    const before = renders.length;
    await list(message(SWAPPED, { appName: 'Your bank' }));
    expect(renders.slice(before).every((r) => r.item?.digest === 'aa' && r.app === 'Register' && r.phase.kind === 'busy')).toBe(true);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0]).toEqual(FIRST);
    expect(send.mock.calls[0][1].item).toEqual(FIRST);
    expect(checks).toHaveLength(1);

    const failing = renders.length;
    await act(async () => fail(new AnswerError('unreachable')));
    expect(await sent).toBe(false);
    expect(renders.slice(failing).every((r) => r.source === undefined)).toBe(true);
    expect(checks).toHaveLength(2);
    expect(checks[1].item).toEqual(SWAPPED);
});

it('a cancelled biometric goes back to the confirmed content, an accepted answer takes it off the list', async () => {
    await checks[0].pass();
    await act(async () => {
        await now().answer('approve', async () => {
            throw new AnswerError('cancelled');
        });
    });
    expect(now().phase.kind).toBe('ready');
    await act(async () => {
        expect(await now().answer('approve', async () => {})).toBe(true);
    });
    expect(useAppMessagesStore.getState().messages).toEqual([]);
    expect(checks).toHaveLength(1);
});

it('a refusal stays on screen once the message is gone, and one kept can be tried again', async () => {
    await checks[0].fail(new AnswerError('unreachable'));
    expect(now().phase).toMatchObject({ kind: 'refused', reason: 'unreachable', app: 'Register' });
    await act(async () => now().retry());
    expect(checks).toHaveLength(2);
    await checks[1].fail(new AnswerError('not-confirmed'));
    expect(useAppMessagesStore.getState().messages).toEqual([]);
    expect(now().message).toBeUndefined();
    expect(now().phase).toMatchObject({ kind: 'refused', reason: 'not-confirmed' });
});

it('a pushed copy with nothing to show is looked up in the list before it is called unreadable', async () => {
    await act(async () => mounted.unmount());
    const refresh = useAppMessagesStore.getState().refresh as jest.Mock;
    refresh.mockClear();
    let listIt!: () => void;
    refresh.mockImplementationOnce(
        () =>
            new Promise<void>((resolve) => {
                listIt = () => {
                    useAppMessagesStore.setState({ messages: [message(FIRST)] });
                    resolve();
                };
            }),
    );
    renders = [];
    checks = [];
    await list(message(undefined as unknown as ConfirmedItem));
    await act(async () => {
        mounted = create(createElement(Probe));
    });
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(now().looking).toBe(true);
    expect(now().item).toBeUndefined();
    expect(checks).toHaveLength(0);
    await act(async () => listIt());
    expect(now().looking).toBe(false);
    expect(now().item).toEqual(FIRST);
    expect(checks).toHaveLength(1);
});

it('a copy that shows is not looked up again', async () => {
    await act(async () => mounted.unmount());
    const refresh = useAppMessagesStore.getState().refresh as jest.Mock;
    refresh.mockClear();
    await act(async () => {
        mounted = create(createElement(Probe));
    });
    expect(refresh).not.toHaveBeenCalled();
    expect(now().looking).toBe(false);
});
