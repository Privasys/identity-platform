// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The gate every sign-in ceremony runs behind: when the sign-in screen shows,
 * that nothing reaches a ceremony without passing it, and that only an
 * approval records anything.
 */

jest.mock('@/utils/storage', () => {
    const store: Record<string, string> = {};
    return {
        getItemAsync: jest.fn(async (key: string) => store[key] ?? null),
        setItemAsync: jest.fn(async (key: string, value: string) => {
            store[key] = value;
        }),
        deleteItemAsync: jest.fn(async (key: string) => {
            delete store[key];
        }),
    };
});
jest.mock('expo-localization', () => ({
    getLocales: () => [{ languageTag: 'en-GB', languageCode: 'en', regionCode: 'GB' }],
}));
// Only mergeStepUpConsent is used from the approval API: nothing here signs.
jest.mock('@/services/fido2', () => ({}));
jest.mock('expo-crypto', () => ({}));

import { readFileSync } from 'fs';
import { join } from 'path';

import { decisionSlot, flow, flowReducer, INITIAL_FLOW, showsSignInScreen, signInGate } from '@/services/connect-flow';
import type { SignInConsentItem } from '@/services/sign-in-attributes';
import { answerSignInScreen, commitSignInConsent, rememberedConsent } from '@/services/sign-in-consent';
import type { QRPayload } from '@/services/sign-in-payload';
import { useConsentStore } from '@/stores/consent';

function payload(clientId: string, extra: Partial<QRPayload> = {}): QRPayload {
    return {
        origin: 'privasys.id',
        sessionId: 'session-1',
        rpId: 'privasys.id',
        brokerUrl: 'wss://broker.example.test',
        clientId,
        appName: 'Example',
        ...extra,
    };
}

const plan: SignInConsentItem[] = [
    { key: 'name', label: 'Name', essential: true, gov: false, hasValue: true },
    { key: 'nickname', label: 'Nickname', essential: false, gov: false, hasValue: true },
];

const records = () => useConsentStore.getState().records.length;

describe('when the sign-in screen shows', () => {
    it.each([
        // fromPush, silent, agent, dataDecided, shows
        [false, false, false, true, false],
        [false, false, false, false, true],
        [false, true, false, true, true],
        [true, false, false, true, true],
        [true, true, false, false, true],
        [false, false, true, true, true],
        [true, false, true, true, true],
        [false, true, true, false, true],
    ])('push %s, silent %s, agent %s, data decided %s: %s', (fromPush, silent, agent, dataDecided, shows) => {
        expect(showsSignInScreen({ fromPush, silent, agent, dataDecided })).toBe(shows);
    });
});

describe('the gate', () => {
    const base = {
        fromPush: false,
        silent: () => false,
        agent: false,
        decided: null,
        planSize: 2,
        remembered: () => null,
    };

    it('proceeds, with nothing shared, for a code scan asking no data', () => {
        expect(signInGate({ ...base, planSize: 0 })).toEqual({ kind: 'proceed', approved: new Set() });
    });

    it('proceeds with the remembered set for a code scan whose data is decided', () => {
        const remembered = new Set(['name']);
        expect(signInGate({ ...base, remembered: () => remembered })).toEqual({ kind: 'proceed', approved: remembered });
    });

    it('shows the screen when the data is not decided', () => {
        expect(signInGate(base)).toEqual({ kind: 'screen' });
    });

    it.each([
        ['a notification', { fromPush: true }],
        ['a passkey that signs silently', { silent: () => true }],
        ['an agent request', { agent: true }],
        ["a sign-in with an app's own passkeys", { ownPasskeys: true }],
    ])('shows the screen for %s, even with nothing to decide', (_n, o) => {
        expect(signInGate({ ...base, ...o, planSize: 0 })).toEqual({ kind: 'screen' });
        expect(signInGate({ ...base, ...o, remembered: () => new Set(['name']) })).toEqual({ kind: 'screen' });
    });

    it('lets the app approval screen decide the request in full', () => {
        const decided = new Set(['nickname']);
        const remembered = jest.fn(() => null);
        expect(signInGate({ ...base, fromPush: true, silent: () => true, agent: true, ownPasskeys: true, decided, remembered }))
            .toEqual({ kind: 'proceed', approved: decided });
        expect(remembered).not.toHaveBeenCalled();
    });

    describe('a device sign-in (a device code, such as `privasys auth login`)', () => {
        const device = { ...base, device: true };
        it('always shows its card, even with a remembered decision, nothing to decide, or a decision already taken', () => {
            const remembered = jest.fn(() => new Set(['email', 'name']));
            expect(signInGate({ ...device, remembered })).toEqual({ kind: 'screen' });
            expect(signInGate({ ...device, planSize: 0 })).toEqual({ kind: 'screen' });
            expect(signInGate({ ...device, decided: new Set(['email']) })).toEqual({ kind: 'screen' });
            // The remembered decision is not even read.
            expect(remembered).not.toHaveBeenCalled();
        });

        it('shows its card whatever the other signals say', () => {
            expect(showsSignInScreen({ fromPush: false, silent: false, agent: false, dataDecided: true, device: true })).toBe(true);
        });
    });

    it('never asks for a remembered decision when no data is asked', () => {
        const remembered = jest.fn(() => new Set(['name']));
        signInGate({ ...base, planSize: 0, remembered });
        expect(remembered).not.toHaveBeenCalled();
    });
});


describe('the app approval screen decision', () => {
    const gate = (decided: ReadonlySet<string> | null, fromPush: boolean) =>
        signInGate({ fromPush, silent: () => false, agent: false, decided, planSize: 2, remembered: () => null });

    it('stands in for the screen once: request A signs, request B from a push shows the screen', () => {
        const slot = decisionSlot();
        slot.set(new Set(['name']));
        expect(gate(slot.take(), false)).toEqual({ kind: 'proceed', approved: new Set(['name']) });
        expect(gate(slot.take(), true)).toEqual({ kind: 'screen' });
    });

    it('is cleared when the flow starts again', () => {
        const slot = decisionSlot();
        slot.set(new Set());
        slot.clear();
        expect(gate(slot.take(), true)).toEqual({ kind: 'screen' });
    });
});
describe('a remembered decision', () => {
    it('stands in only when it is persistent and covers the whole plan, never for an empty one', () => {
        const p = payload('remembered-client');
        expect(rememberedConsent(p, null, plan)).toBeNull();
        commitSignInConsent(p, null, plan, new Set(['name']), true);
        expect(rememberedConsent(p, null, plan)).toEqual(new Set(['name']));
        expect(rememberedConsent(p, null, [])).toBeNull();
        expect(rememberedConsent(p, null, [...plan, { key: 'email', label: 'Email', essential: false, gov: false, hasValue: true }]))
            .toBeNull();
        commitSignInConsent(p, null, plan, new Set(['name']), false);
        expect(rememberedConsent(p, null, plan)).toBeNull();
    });

    it('never stands in for a device sign-in, even one remembered before this rule, and none is recorded from one', () => {
        const p = payload('device-client');
        // Remembered earlier, when the request did not say it was a device's.
        commitSignInConsent(p, null, plan, new Set(['name']), true);
        expect(rememberedConsent(p, null, plan)).toEqual(new Set(['name']));
        expect(rememberedConsent({ ...p, device: true }, null, plan)).toBeNull();
        // Approving a device sign-in with "remember" asked records nothing persistent.
        const q = payload('device-only-client');
        commitSignInConsent({ ...q, device: true }, null, plan, new Set(['name']), true);
        expect(rememberedConsent(q, null, plan)).toBeNull();
    });
});

describe('"Always share"', () => {
    it('is off until the holder switches it on', () => {
        const src = readFileSync(join(__dirname, '../routes/connect.tsx'), 'utf8');
        expect(src).toMatch(/const \[consentRemember, setConsentRemember\] = useState\(false\);/);
        expect(src).not.toMatch(/setConsentRemember\(true\)/);
        expect(src).toMatch(/device: payload\.device === true(,| \|\| !!payload\.insightsCard,)/);
    });

    it('is never offered on a device sign-in\'s card', () => {
        const step = readFileSync(join(__dirname, '../components/connect/SignInStep.tsx'), 'utf8');
        expect(step).toMatch(/persistent=\{hasData && qr\.device !== true \?/);
    });
});

describe('the sign-in screen', () => {
    it('signs nothing and records nothing until it is approved', async () => {
        const ceremony = jest.fn(async () => undefined);
        const before = records();
        const state = flowReducer(INITIAL_FLOW, flow.askSignIn(ceremony));
        expect(state.step).toBe('sign-in');
        // Deny, back, or leaving the screen: the waiting ceremony is dropped.
        const left = flowReducer(state, flow.go('done'));
        expect(left).toEqual({ step: 'done' });
        expect(ceremony).not.toHaveBeenCalled();
        expect(records()).toBe(before);
    });

    it('records the decision on approval, then runs the ceremony once', async () => {
        const ceremony = jest.fn(async () => undefined);
        const state = flowReducer(INITIAL_FLOW, flow.askSignIn(ceremony));
        if (state.step !== 'sign-in') throw new Error('expected the sign-in screen');
        const before = records();
        const approved = answerSignInScreen({
            payload: payload('approve-client'),
            att: null,
            items: plan,
            selected: new Set(['name']),
            remember: true,
            remembered: null,
        });
        expect(approved).toEqual(new Set(['name']));
        expect(records()).toBe(before + 1);
        await state.next();
        await state.next();
        expect(ceremony).toHaveBeenCalledTimes(1);
    });

    it('records nothing when there is no data, or the remembered decision is kept as it was', () => {
        const before = records();
        expect(answerSignInScreen({
            payload: payload('no-data-client'), att: null, items: [], selected: new Set(), remember: true, remembered: null,
        })).toEqual(new Set());
        expect(answerSignInScreen({
            payload: payload('kept-client'),
            att: null,
            items: plan,
            selected: new Set(['name', 'nickname']),
            remember: true,
            remembered: new Set(['name', 'nickname']),
        })).toEqual(new Set(['name', 'nickname']));
        expect(records()).toBe(before);
    });

    it('records a changed tick, or "Always share" turned off', () => {
        const before = records();
        const remembered = new Set(['name', 'nickname']);
        answerSignInScreen({
            payload: payload('changed-client'), att: null, items: plan, selected: new Set(['name']), remember: true, remembered,
        });
        answerSignInScreen({
            payload: payload('changed-client'), att: null, items: plan, selected: new Set(['name', 'nickname']), remember: false, remembered,
        });
        expect(records()).toBe(before + 2);
    });
});

/**
 * The route itself is a screen of native calls and is not rendered here, so
 * its wiring is read from the source: every ceremony is called inside a
 * gateThen(...) call, the sign-in screen's decision is recorded in one handler,
 * and Deny only leaves.
 */
describe('the connect route', () => {
    const src = readFileSync(join(__dirname, '../routes/connect.tsx'), 'utf8').replace(/\r\n/g, '\n');

    /** The [start, end) spans of every `gateThen(...)` call's arguments. */
    function gateSpans(): [number, number][] {
        const spans: [number, number][] = [];
        const re = /\bgateThen\(/g;
        let m: RegExpExecArray | null;
        while ((m = re.exec(src))) {
            let depth = 1;
            let i = m.index + m[0].length;
            for (; i < src.length && depth > 0; i++) {
                if (src[i] === '(') depth++;
                else if (src[i] === ')') depth--;
            }
            spans.push([m.index, i]);
        }
        return spans;
    }

    /** A function's body, from its declaration to the matching close. */
    function bodyOf(name: string): string {
        const at = src.indexOf(`const ${name} = `);
        expect(at).toBeGreaterThan(-1);
        const open = src.indexOf('{', src.indexOf('=>', at));
        let depth = 0;
        for (let i = open; i < src.length; i++) {
            if (src[i] === '{') depth++;
            else if (src[i] === '}' && --depth === 0) return src.slice(open, i + 1);
        }
        throw new Error(`no body for ${name}`);
    }

    it.each(['doAuthenticate', 'doRegister', 'doVoucherOnly', 'doStepUpApprove'])(
        'calls %s only behind the gate',
        (name) => {
            const spans = gateSpans();
            const calls = [...src.matchAll(new RegExp(`\\b${name}\\(`, 'g'))].map((m) => m.index!);
            expect(calls.length).toBeGreaterThan(0);
            for (const at of calls) {
                expect({ name, at, gated: spans.some(([s, e]) => at > s && at < e) })
                    .toEqual({ name, at, gated: true });
            }
        },
    );

    it('has no other way to the ceremony: no "Sign in?" step, no bypass helpers', () => {
        expect(src).not.toMatch(/'confirm'/);
        expect(src).not.toMatch(/\basksFirst\b|\bsignInOrRegister\b|\bensureConsentThen\b|\bhandleConfirm\b/);
    });

    it('carries no decision from one request to the next', () => {
        const start = bodyOf('startFlow');
        expect(start).toMatch(/\bdecided\.clear\(\);/);
        expect(start).toMatch(/\brememberedRef\.current = null;/);
        expect(start).toMatch(/\bapprovedAttrsRef\.current = null;/);
        // The gate takes the decision, so it is used once.
        expect(bodyOf('gateThen')).toMatch(/decided: decided\.take\(\),/);
        expect([...src.matchAll(/\bdecided\.set\(/g)]).toHaveLength(1);
        expect(bodyOf('handleApprove')).toMatch(/\bdecided\.set\(/);
    });

    it('records the sign-in screen decision only on approval, and Deny only leaves', () => {
        expect([...src.matchAll(/\banswerSignInScreen\(/g)]).toHaveLength(1);
        expect(bodyOf('handleSignInApprove')).toMatch(/\banswerSignInScreen\(/);
        expect([...src.matchAll(/\bcommitSignInConsent\(/g)]).toHaveLength(1);
        expect(bodyOf('handleApprove')).toMatch(/\bcommitSignInConsent\(/);
        expect(bodyOf('handleReject').replace(/\s+/g, ' ').trim()).toBe("{ if (pendingId) usePendingSignInsStore.getState().forget(pendingId); router.replace('/(tabs)'); }");
    });
});
