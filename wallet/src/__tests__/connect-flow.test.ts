// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The connect flow's steps: each waiting step carries what it resumes, and
 * what it resumes runs at most once.
 */

import { flow, flowReducer, INITIAL_FLOW, once, type FlowState, type PendingRelay } from '@/services/connect-flow';

function reduce(...actions: Parameters<typeof flowReducer>[1][]): FlowState {
    return actions.reduce(flowReducer, INITIAL_FLOW);
}

describe('the connect flow steps', () => {
    it('starts by asking what the request is', () => {
        expect(INITIAL_FLOW).toEqual({ step: 'loading' });
    });

    it('moves to a plain step and carries nothing over', () => {
        const state = reduce(flow.askConsent(async () => undefined), flow.go('authenticating'));
        expect(state).toEqual({ step: 'authenticating' });
    });

    it('carries the consent and selfie continuations on their steps', async () => {
        const ran: string[] = [];
        const consent = reduce(flow.askConsent(async () => void ran.push('consent')));
        expect(consent.step).toBe('consent');
        if (consent.step === 'consent') await consent.next();

        const selfie = flowReducer(consent, flow.askSelfie(async () => void ran.push('selfie')));
        expect(selfie.step).toBe('selfie');
        if (selfie.step === 'selfie') await selfie.next();
        expect(ran).toEqual(['consent', 'selfie']);
    });

    it('carries what the acquisition step resumes', () => {
        const ceremony = reduce(flow.acquireThenSignIn(['email'], async () => undefined));
        expect(ceremony).toMatchObject({ step: 'acquire-attributes', missing: ['email'], resume: { kind: 'ceremony' } });

        const pending = { payload: { rpId: 'privasys.id' } } as unknown as PendingRelay;
        const relay = reduce(flow.acquireThenRelay(['name'], pending));
        expect(relay).toEqual({ step: 'acquire-attributes', missing: ['name'], resume: { kind: 'relay', pending } });
    });

    it('carries the error message and the presence verdict', () => {
        expect(reduce(flow.fail('Could not reach the app'))).toEqual({ step: 'error', message: 'Could not reach the app' });
        expect(reduce(flow.presenceFailed(true))).toEqual({ step: 'presence-failed', retryable: true });
    });

    it('never stores a thenable state', () => {
        // A state with a `then` member would be mistaken for a promise wherever
        // it is awaited.
        const state = reduce(flow.askConsent(async () => undefined));
        expect('then' in state).toBe(false);
    });
});

describe('a continuation', () => {
    it('runs once however often it is called', async () => {
        let runs = 0;
        const cont = once(async () => {
            runs++;
        });
        await Promise.all([cont(), cont()]);
        await cont();
        expect(runs).toBe(1);
    });

    it('stored by a step runs once even when the step is answered twice', async () => {
        let runs = 0;
        const state = reduce(flow.askSelfie(async () => {
            runs++;
        }));
        if (state.step !== 'selfie') throw new Error('expected the selfie step');
        await state.next();
        await state.next();
        expect(runs).toBe(1);
    });

    it('stored for the acquisition step runs once', async () => {
        let runs = 0;
        const state = reduce(flow.acquireThenSignIn(['email'], async () => {
            runs++;
        }));
        if (state.step !== 'acquire-attributes' || state.resume.kind !== 'ceremony') throw new Error('expected a ceremony');
        await state.resume.run();
        await state.resume.run();
        expect(runs).toBe(1);
    });
});
