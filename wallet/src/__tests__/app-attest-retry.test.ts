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
