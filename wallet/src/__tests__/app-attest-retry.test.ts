// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * App Attest failing on Apple's side (DCError 0, unknownSystemFailure) gets
 * one more try a moment later; any other failure gets none; and after the
 * retry, as before, the wallet goes on with no token.
 */

jest.mock('react-native', () => ({ Platform: { OS: 'ios' } }));
jest.mock('../../modules/app-attest/src/index', () => ({
    getState: jest.fn(),
    reset: jest.fn(async () => undefined),
    generateKey: jest.fn(),
    attestKey: jest.fn(),
    generateAssertion: jest.fn(),
}));

import * as AppAttest from '../../modules/app-attest/src/index';
import { getAttestationServerToken } from '../services/app-attest';

const getState = AppAttest.getState as jest.Mock;
const apple = (n: number) => new Error(`The operation couldn’t be completed. (com.apple.devicecheck.error error ${n}.)`);

beforeEach(() => {
    getState.mockReset();
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});

describe('App Attest failing on Apple\'s side', () => {
    it('is tried once more, and only once', async () => {
        getState.mockRejectedValue(apple(0));
        await expect(getAttestationServerToken()).resolves.toBe('');
        expect(getState).toHaveBeenCalledTimes(2);
    });

    it('is not retried for another failure', async () => {
        getState.mockRejectedValue(apple(1));
        await expect(getAttestationServerToken()).resolves.toBe('');
        expect(getState).toHaveBeenCalledTimes(1);
    });
});

describe('Token requests made at the same time', () => {
    const fetchMock = jest.fn();
    beforeEach(() => {
        fetchMock.mockReset();
        fetchMock.mockImplementation(async (url: string) =>
            url.endsWith('/app-challenge')
                ? { ok: true, json: async () => ({ challenge: 'c' }) }
                : { ok: true, json: async () => ({ token: 'jwt' }) },
        );
        (global as any).fetch = fetchMock;
        getState.mockResolvedValue({ keyId: 'k', attested: true });
        (AppAttest.generateAssertion as jest.Mock).mockReset().mockResolvedValue('a');
    });

    it('share one App Attest assertion and one token', async () => {
        const tokens = await Promise.all([getAttestationServerToken(), getAttestationServerToken(), getAttestationServerToken()]);
        expect(tokens).toEqual(['jwt', 'jwt', 'jwt']);
        expect(AppAttest.generateAssertion).toHaveBeenCalledTimes(1);
    });

    it('do not share once the first has ended', async () => {
        await getAttestationServerToken();
        await getAttestationServerToken();
        expect(AppAttest.generateAssertion).toHaveBeenCalledTimes(2);
    });

    it('share a failure too, and the next request starts afresh', async () => {
        getState.mockRejectedValueOnce(apple(1));
        const both = await Promise.all([getAttestationServerToken(), getAttestationServerToken()]);
        expect(both).toEqual(['', '']);
        expect(getState).toHaveBeenCalledTimes(1);
        await expect(getAttestationServerToken()).resolves.toBe('jwt');
    });
});
