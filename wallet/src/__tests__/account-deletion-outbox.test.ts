// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The marks this wallet sends for an account deletion, against a privasys.id
 * that keeps a mark per identity. What must hold however the calls interleave:
 * once the holder has cancelled, no identity is left marked.
 */

const mockDisk = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: async (k: string) => mockDisk.get(k) ?? null,
    setItemAsync: async (k: string, v: string) => void mockDisk.set(k, v),
    deleteItemAsync: async (k: string) => void mockDisk.delete(k),
}));
jest.mock('@/services/crypto', () => ({ ed25519: { sign: () => new Uint8Array(64) } }));
jest.mock('@/i18n', () => ({ currentLocale: () => 'en-GB', i18next: { t: (k: string) => k } }));
const mockIds: string[] = [];
jest.mock('@/services/devices', () => ({
    localRegistry: async () => ({ identities: mockIds.map((userHandle) => ({ userHandle })) }),
}));
jest.mock('@/services/identities', () => ({
    deriveRecoveryKey: () => ({ secretKey: new Uint8Array(32) }),
    epochCandidates: async () => [null],
    identityChallenge: async () => 'AAAA',
}));
jest.mock('@/services/wipe', () => ({ wipeWallet: jest.fn() }));
jest.mock('@/stores/notice', () => ({ notify: jest.fn() }));
jest.mock('@/stores/profile', () => ({ useProfileStore: { getState: () => ({ profile: { pairwiseSeed: 'seed' } }) } }));
jest.mock('@/stores/auth', () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { create } = require('zustand');
    return {
        useAuthStore: create((set: (o: object) => void) => ({
            privasysId: null,
            setPrivasysId: (privasysId: unknown) => set({ privasysId }),
        })),
    };
});
jest.mock('@/services/privasys-id', () => ({
    ensurePrivasysSession: async () => {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        require('@/stores/auth').useAuthStore.setState({
            privasysId: { sessionToken: 'fresh', sessionExpiresAt: Date.now() + 60_000 },
        });
        return { sessionToken: 'fresh' };
    },
}));
const mockIdp = jest.fn();
jest.mock('@/services/idp-json', () => ({ idpJson: (path: string, init?: RequestInit) => mockIdp(path, init) }));

type Deletion = typeof import('@/services/account-deletion');
type Events = typeof import('@/services/account-deletion-events');
type Auth = typeof import('@/stores/auth');

const DATE = '2027-01-06T10:00:00Z';
const OUTBOX = 'privasys.account-deletion.outbox';
const STATE = 'privasys.account-deletion.state';

let deletion: Deletion;
let events: Events;
let auth: Auth;

/** privasys.id. */
let main: string | null;
let marks: Map<string, string>;
let sent: string[];
/** Runs for each identity request before it is answered; may throw or wait. */
let onMark: (userId: string, action: string) => Promise<void> | void;
/** Runs after an identity request took effect, before its answer is read. */
let afterMark: (userId: string, action: string) => Promise<void> | void;

/** The app starts again: what is in memory is gone, what is stored is not. */
function restart(session: boolean) {
    jest.resetModules();
    /* eslint-disable @typescript-eslint/no-require-imports */
    deletion = require('@/services/account-deletion');
    events = require('@/services/account-deletion-events');
    auth = require('@/stores/auth');
    /* eslint-enable @typescript-eslint/no-require-imports */
    if (session) signIn();
}
const signIn = (sessionToken = 'cached') =>
    auth.useAuthStore.setState({ privasysId: { sessionToken, sessionExpiresAt: Date.now() + 60_000 } } as never);
const settle = async () => {
    for (let i = 0; i < 200; i++) await Promise.resolve();
};
const stored = () => JSON.parse(mockDisk.get(OUTBOX) ?? 'null') as { action: string; pending: string[] } | null;
const leftover = (o: object) => mockDisk.set(OUTBOX, JSON.stringify(o));

beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    mockDisk.clear();
    mockIds.splice(0, mockIds.length, 'a', 'b', 'c');
    main = null;
    marks = new Map();
    sent = [];
    onMark = () => undefined;
    afterMark = () => undefined;
    mockIdp.mockReset().mockImplementation(async (path: string, init: RequestInit = {}) => {
        if (path === '/account-deletion/identity') {
            const { user_id, action, delete_at } = JSON.parse(String(init.body));
            await onMark(user_id, action);
            sent.push(`${action}:${user_id}`);
            if (action === 'schedule') marks.set(user_id, delete_at);
            else marks.delete(user_id);
            await afterMark(user_id, action);
            return { status: 200, body: {} };
        }
        if (init.method === 'POST') main = DATE;
        if (init.method === 'DELETE') main = null;
        if (init.method === 'POST') return { status: 200, body: { delete_at: DATE } };
        return { status: 200, body: main ? { state: 'pending', delete_at: main } : { state: 'none' } };
    });
    restart(false);
});
afterEach(() => jest.restoreAllMocks());

describe('a deletion confirmed on this phone', () => {
    it('marks every identity and leaves nothing waiting', async () => {
        await expect(deletion.confirmDeletion('r')).resolves.toBe(DATE);
        expect([...marks]).toEqual([['a', DATE], ['b', DATE], ['c', DATE]]);
        expect(stored()).toBeNull();
    });

    it.each(['a', 'c'])('cancelled while %s is being marked: none stays marked', async (at) => {
        let cancel: Promise<void> | undefined;
        onMark = async (u, action) => {
            if (u !== at || action !== 'schedule' || cancel) return;
            cancel = deletion.cancelDeletion();
            await settle();
        };
        await deletion.confirmDeletion('r');
        await cancel;
        expect(marks.size).toBe(0);
        expect(main).toBeNull();
        expect(stored()).toBeNull();
        // Nothing is scheduled once the cancel is stored.
        const from = sent.indexOf(`schedule:${at}`);
        expect(sent.slice(from + 1)).toEqual(['cancel:a', 'cancel:b', 'cancel:c']);
    });

    it('stores the cancel at once, without waiting for the send under way', async () => {
        let go = () => undefined as void;
        onMark = (_u, action) => (action === 'schedule' ? new Promise<void>((r) => (go = r)) : undefined);
        const confirming = deletion.confirmDeletion('r');
        await settle();
        const cancelling = deletion.cancelIdentityMarks();
        await settle();
        expect(stored()).toMatchObject({ action: 'cancel', pending: ['a', 'b', 'c'] });
        go();
        await Promise.all([confirming, cancelling]);
        expect(marks.size).toBe(0);
    });

    it('a cancel after a failed send reaches the identities already marked too', async () => {
        onMark = (u, action) => {
            if (u === 'b' && action === 'schedule') throw new Error('offline');
        };
        await deletion.confirmDeletion('r');
        expect(stored()).toMatchObject({ action: 'schedule', pending: ['b'] });
        await deletion.cancelDeletion();
        expect(sent.slice(-3)).toEqual(['cancel:a', 'cancel:b', 'cancel:c']);
        expect(marks.size).toBe(0);
    });

    it('a cancel that could not be sent is kept and sent at the next start', async () => {
        await deletion.confirmDeletion('r');
        onMark = () => {
            throw new Error('offline');
        };
        await deletion.cancelDeletion();
        expect(marks.size).toBe(3);
        expect(stored()).toMatchObject({ action: 'cancel', pending: ['a', 'b', 'c'] });
        onMark = () => undefined;
        restart(false);
        await events.deletionStartup();
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
    });

    it('a call made as a run ends still gets its entry sent', async () => {
        await deletion.confirmDeletion('r');
        for (let ticks = 0; ticks < 40; ticks++) {
            marks.set('a', DATE);
            const running = deletion.flushDeletionOutbox();
            for (let i = 0; i < ticks; i++) await Promise.resolve();
            await deletion.cancelIdentityMarks();
            await running;
            expect(marks.size).toBe(0);
            expect(stored()).toBeNull();
        }
    });
});

describe('a schedule left from an earlier run', () => {
    // Two phones: this one keeps an unsent mark, the other one cancels, and
    // the notification here is never tapped.
    const twoPhones = async () => {
        onMark = (u) => {
            if (u !== 'a') throw new Error('offline');
        };
        await deletion.confirmDeletion('r');
        onMark = () => undefined;
        expect(stored()?.pending).toEqual(['b', 'c']);
        sent = [];
    };

    it('cancelled on another phone: becomes a cancel for every identity', async () => {
        await twoPhones();
        main = null;
        restart(true);
        await events.deletionStartup();
        expect(sent).toEqual(['cancel:a', 'cancel:b', 'cancel:c']);
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
        await expect(deletion.loadDeletionState()).resolves.toEqual({ state: 'none' });
    });

    it('covers an identity whose answer was lost, and one no longer in the registry', async () => {
        afterMark = (u) => {
            if (u === 'b') throw new Error('the answer was lost');
        };
        await deletion.confirmDeletion('r');
        afterMark = () => undefined;
        expect([...marks.keys()]).toEqual(['a', 'b', 'c']);
        expect(stored()?.pending).toEqual(['b']);
        mockIds.splice(0, 1);
        mockDisk.delete(STATE);
        main = null;
        restart(true);
        await deletion.flushDeletionOutbox();
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
    });

    it('with no session to ask with, is held and nothing is sent', async () => {
        await twoPhones();
        main = null;
        restart(false);
        await events.deletionStartup();
        expect(sent).toEqual([]);
        expect(stored()).toMatchObject({ action: 'schedule', pending: ['b', 'c'] });
        // The holder signs in later: privasys.id is asked, and it is a cancel.
        signIn();
        await settle();
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
    });

    it('is held when privasys.id does not answer', async () => {
        await twoPhones();
        restart(true);
        const answer = mockIdp.getMockImplementation()!;
        for (const reply of [{ status: 401, body: null }, { status: 200, body: {} }, { status: 502, body: { state: 'none' } }]) {
            mockIdp.mockImplementation(async (p: string, i?: RequestInit) => (p === '/account-deletion' ? reply : answer(p, i)));
            await deletion.flushDeletionOutbox();
            expect(sent).toEqual([]);
            expect(stored()).toMatchObject({ action: 'schedule', pending: ['b', 'c'] });
        }
    });

    it('is sent when that same deletion is still pending', async () => {
        await twoPhones();
        restart(true);
        await events.deletionStartup();
        expect(sent).toEqual(['schedule:b', 'schedule:c']);
        expect(stored()).toBeNull();
    });

    it('is not sent for a deletion with another date', async () => {
        await twoPhones();
        main = '2027-01-09T10:00:00Z';
        restart(true);
        await deletion.flushDeletionOutbox();
        expect(sent).toEqual([]);
        expect(stored()).toMatchObject({ action: 'schedule', pending: ['b', 'c'] });
    });

    it('stored by an older version, with no id, follows the same rules', async () => {
        leftover({ action: 'schedule', deleteAt: DATE, pending: ['b'] });
        marks.set('a', DATE);
        restart(true);
        await deletion.flushDeletionOutbox();
        expect(sent).toEqual(['cancel:a', 'cancel:b', 'cancel:c']);
        expect(marks.size).toBe(0);
        main = DATE;
        sent = [];
        leftover({ action: 'schedule', deleteAt: DATE, pending: ['b'] });
        await deletion.flushDeletionOutbox();
        expect(sent).toEqual(['schedule:b']);
        expect(stored()).toBeNull();
    });
});

describe('cancelled elsewhere', () => {
    it('after every identity was marked: found at the next start, and unmarked', async () => {
        await deletion.confirmDeletion('r');
        expect(stored()).toBeNull();
        main = null;
        restart(true);
        await events.deletionStartup();
        expect(marks.size).toBe(0);
    });

    // The other phone cancels everything between two of this phone's sends, and
    // its push is never tapped: this phone marks one identity again after it.
    const cancelledBetweenSends = () => {
        let done = false;
        afterMark = (u, action) => {
            if (u !== 'a' || action !== 'schedule' || done) return;
            done = true;
            main = null;
            marks.clear();
        };
    };

    it('on another phone between two sends: found once they are sent, and unmarked', async () => {
        cancelledBetweenSends();
        await deletion.confirmDeletion('r');
        expect(sent).toContain('schedule:c');
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
        await expect(deletion.loadDeletionState()).resolves.toEqual({ state: 'none' });
    });

    it('the same, with no answer afterwards: found when a session comes later', async () => {
        const answer = mockIdp.getMockImplementation()!;
        cancelledBetweenSends();
        mockIdp.mockImplementation(async (p: string, i?: RequestInit) => {
            if (p === '/account-deletion' && !i?.method) throw new Error('offline');
            return answer(p, i);
        });
        await deletion.confirmDeletion('r');
        expect([...marks.keys()]).toEqual(['b', 'c']);
        expect(stored()).toBeNull();
        mockIdp.mockImplementation(answer);
        restart(false);
        await events.deletionStartup();
        expect([...marks.keys()]).toEqual(['b', 'c']);
        signIn('later');
        await settle();
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
    });

    it('a new confirmation right after a stale one is not undone by the session it brings', async () => {
        await deletion.confirmDeletion('r');
        main = null;
        restart(false);
        await events.deletionStartup();
        // Signs in, which also makes the wallet look again at what it knew.
        await deletion.confirmDeletion('r2');
        await settle();
        expect([...marks.keys()].sort()).toEqual(['a', 'b', 'c']);
        expect(stored()).toBeNull();
        await expect(deletion.loadDeletionState()).resolves.toMatchObject({ state: 'pending', deleteAt: DATE });
    });

    it('a phrase recovery during a schedule wins over it', async () => {
        // privasys.id cancels the main mark itself; device-flows then calls this.
        let recovery: Promise<void> | undefined;
        onMark = async (u, action) => {
            if (u !== 'b' || action !== 'schedule' || recovery) return;
            main = null;
            recovery = deletion.cancelIdentityMarks();
            await settle();
        };
        await deletion.confirmDeletion('r');
        await recovery;
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
    });

    it('while the confirmation is being answered: asks before marking', async () => {
        const answer = mockIdp.getMockImplementation()!;
        mockIdp.mockImplementation(async (p: string, i?: RequestInit) => {
            const r = await answer(p, i);
            if (p === '/account-deletion' && i?.method === 'POST') {
                main = null;
                await deletion.cancelIdentityMarks();
            }
            return r;
        });
        await deletion.confirmDeletion('r');
        expect(sent.some((s) => s.startsWith('schedule'))).toBe(false);
        expect(marks.size).toBe(0);
        expect(stored()).toBeNull();
    });

    it('an answer from before a new confirmation does not cancel it', async () => {
        restart(true);
        const answer = mockIdp.getMockImplementation()!;
        let reply = () => undefined as void;
        mockIdp.mockImplementationOnce(async () => {
            await new Promise<void>((r) => (reply = r));
            return { status: 200, body: { state: 'none' } };
        });
        const refreshing = deletion.refreshDeletionState();
        await settle();
        mockIdp.mockImplementation(answer);
        await deletion.confirmDeletion('r');
        reply();
        await expect(refreshing).resolves.toMatchObject({ state: 'pending', deleteAt: DATE });
        expect(marks.size).toBe(3);
    });
});

it('clearing the wallet during a send writes nothing back', async () => {
    onMark = async (u) => {
        if (u === 'a') await deletion.clearAccountDeletionLocalState();
    };
    await deletion.confirmDeletion('r');
    expect(mockDisk.size).toBe(0);
});
