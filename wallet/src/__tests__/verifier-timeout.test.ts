// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { VERIFIER_TIMEOUT_MS, VerifierTimeoutError, withVerifierTimeout } from '@/services/verifier-timeout';

beforeEach(() => {
    jest.useFakeTimers();
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterEach(() => {
    jest.useRealTimers();
    jest.restoreAllMocks();
});

it('ends a verifier call that never answers, with an error the holder can act on', async () => {
    const stalled = withVerifierTimeout(new Promise(() => undefined), '/verify');
    jest.advanceTimersByTime(VERIFIER_TIMEOUT_MS);
    await expect(stalled).rejects.toBeInstanceOf(VerifierTimeoutError);
    await expect(stalled).rejects.toThrow(/didn't answer in time/);
});

it('passes on an answer that comes in time, and its error', async () => {
    await expect(withVerifierTimeout(Promise.resolve({ status: 200 }), '/verify')).resolves.toEqual({ status: 200 });
    await expect(withVerifierTimeout(Promise.reject(new Error('broken pipe')), '/verify')).rejects.toThrow('broken pipe');
});
