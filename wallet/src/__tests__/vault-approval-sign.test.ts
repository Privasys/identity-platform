// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A single vault approval signs the binding the card was checked against and
 * nothing else: a challenge other than the request's vault_op is never signed.
 */

jest.mock('../services/fido2', () => ({ signBoundApproval: jest.fn(async () => ({ id: 'cred' })) }));
jest.mock('../services/devices', () => ({ myDeviceTag: jest.fn() }));
jest.mock('../stores/auth', () => ({ useAuthStore: { getState: () => ({}) } }));

import { signBoundApproval } from '../services/fido2';
import { approveVaultApproval, challengeIsVaultOp, type VaultApprovalRequest } from '../services/vault-approval-api';
import type { Credential } from '../stores/auth';

const OP = 'q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80';
const credential = { keyAlias: 'key', credentialId: 'cred', serverRpId: 'privasys.id' } as Credential;
const request = (challenge: string) =>
    ({ vault_op: OP, options: { publicKey: { challenge, rpId: 'privasys.id' } }, summary: {} }) as unknown as VaultApprovalRequest;

beforeEach(() => {
    (signBoundApproval as jest.Mock).mockClear();
    (global as any).fetch = jest.fn(async () => ({ ok: true, status: 200, text: async () => '' }));
});

it('compares the challenge with the vault_op, padding aside', () => {
    expect(challengeIsVaultOp(OP, OP)).toBe(true);
    expect(challengeIsVaultOp(`${OP}=`, OP)).toBe(true);
    expect(challengeIsVaultOp('A'.repeat(43), OP)).toBe(false);
    expect(challengeIsVaultOp(undefined, OP)).toBe(false);
    expect(challengeIsVaultOp(OP, '')).toBe(false);
});

it('signs the operation the card shows', async () => {
    await approveVaultApproval(request(OP), credential);
    expect(signBoundApproval).toHaveBeenCalledTimes(1);
});

it('signs nothing when the challenge is another operation', async () => {
    await expect(approveVaultApproval(request('A'.repeat(43)), credential)).rejects.toThrow(/other than the operation shown/);
    expect(signBoundApproval).not.toHaveBeenCalled();
    expect(global.fetch).not.toHaveBeenCalled();
});
