// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));
jest.mock('@/services/vault-approval-v2', () => ({
    ...jest.requireActual('@/services/vault-approval-v2'),
    checkV2: jest.fn(),
    releaseVerdict: jest.fn(),
}));
jest.mock('@/services/vault-reshare', () => ({
    ...jest.requireActual('@/services/vault-reshare'),
    checkReshare: jest.fn(),
}));
jest.mock('@/services/holder-store', () => ({ holderApprovalStands: jest.fn() }));

import { computeVaultOp } from '@/services/vault-approval-batch';
import { holderApprovalStands } from '@/services/holder-store';
import { checkV2, releaseVerdict } from '@/services/vault-approval-v2';
import { checkReshare } from '@/services/vault-reshare';
import {
    checkAllowsApproval,
    checkVaultRequest,
    isSettledCheck,
    needsVaultCheck,
    vaultCheckFor,
    type VaultCheck,
} from '@/services/vault-request-check';

const NOW = 1_800_000_000;
const release = { version: 'v0.42.0', url: 'https://example.test/release' };
const req = (operation: string, extra: Record<string, unknown> = {}) => ({
    vault_op: 'op',
    summary: { operation, handle: 'app/abc/storage-kek/v1', measurement: 'aa', ...extra },
});

beforeEach(() => {
    (checkV2 as jest.Mock).mockReset();
    (releaseVerdict as jest.Mock).mockReset();
    (checkReshare as jest.Mock).mockReset();
    (holderApprovalStands as jest.Mock).mockReset();
});

describe('checkVaultRequest', () => {
    it('refuses a request whose binding does not hold, and asks nothing of GitHub', async () => {
        (checkV2 as jest.Mock).mockReturnValue(null);
        await expect(checkVaultRequest(req('promote'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(checkV2).toHaveBeenCalledWith('op', expect.objectContaining({ operation: 'promote' }), NOW);
        expect(releaseVerdict).not.toHaveBeenCalled();
    });

    it('passes a bound request on a published release, with what it binds', async () => {
        (checkV2 as jest.Mock).mockReturnValue({
            op: 'update_policy_from',
            builds: ['b1'],
            billingIds: ['bill'],
            successor: undefined,
            newPolicy: { n: 1 },
            currentPolicy: { n: 0 },
        });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'ok', release, platform: { kind: 'default' } });
        await expect(checkVaultRequest(req('update_policy_from', { vault_release: 'vault-v0.42.0' }), NOW)).resolves.toEqual({
            kind: 'ok',
            release,
            platform: { kind: 'default' },
            successor: undefined,
            newPolicy: { n: 1 },
            currentPolicy: { n: 0 },
        });
        expect(releaseVerdict).toHaveBeenCalledWith(['b1'], ['update_policy_from'], { hint: 'vault-v0.42.0', billingIds: ['bill'] });
    });

    it('takes no release hint that is not a string', async () => {
        (checkV2 as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [] });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'unreachable' });
        await expect(checkVaultRequest(req('export', { vault_release: 7 }), NOW)).resolves.toEqual({ kind: 'unreachable' });
        expect(releaseVerdict).toHaveBeenCalledWith(['b1'], ['export'], { hint: undefined, billingIds: [] });
    });

    it('checks a key renewal against its resharing context and its binding', async () => {
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a', 'b', 'c'], threshold: 2 });
        (checkV2 as jest.Mock).mockReturnValue({ op: 'reshare', builds: ['mr'] });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'ok', release });
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({
            kind: 'ok',
            release,
            quorum: { vaults: 3, threshold: 2 },
        });
        expect(releaseVerdict).toHaveBeenCalledWith(['mr'], ['reshare']);
    });

    it('refuses a key renewal whose context or binding does not hold', async () => {
        (checkReshare as jest.Mock).mockReturnValue(null);
        (checkV2 as jest.Mock).mockReturnValue({ op: 'reshare' });
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: [], threshold: 1 });
        (checkV2 as jest.Mock).mockReturnValue(null);
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(releaseVerdict).not.toHaveBeenCalled();
    });

    it("refuses a holder approval that is not this phone's to give, and asks nothing of GitHub", async () => {
        const holder = { holderId: 'ab'.repeat(32), holderHead: 'cd'.repeat(32) };
        (checkV2 as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [], holder });
        (holderApprovalStands as jest.Mock).mockResolvedValue(false);
        await expect(checkVaultRequest(req('export'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(holderApprovalStands).toHaveBeenCalledWith(holder.holderId, holder.holderHead);
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a'], threshold: 1 });
        (checkV2 as jest.Mock).mockReturnValue({ op: 'reshare', builds: ['mr'], holder });
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(releaseVerdict).not.toHaveBeenCalled();
    });

    it("checks this phone's holder approval as any other", async () => {
        const holder = { holderId: 'ab'.repeat(32), holderHead: 'cd'.repeat(32) };
        (checkV2 as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [], holder });
        (holderApprovalStands as jest.Mock).mockResolvedValue(true);
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'ok', release });
        await expect(checkVaultRequest(req('export'), NOW)).resolves.toMatchObject({ kind: 'ok', release });
    });

    it('asks nothing of the holder record for an issuer approval', async () => {
        (checkV2 as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [] });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'ok', release });
        await checkVaultRequest(req('export'), NOW);
        expect(holderApprovalStands).not.toHaveBeenCalled();
    });

    it('passes on a refused release verdict as it is', async () => {
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a'], threshold: 1 });
        (checkV2 as jest.Mock).mockReturnValue({ op: 'reshare' });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'unpublished', build: 'mr' });
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'unpublished', build: 'mr' });
    });
});

describe('vaultCheckFor', () => {
    const handle = 'app:abcd:policy';
    const nonce = 'n'.repeat(64);
    const exp = NOW + 300;
    const appPolicy = (vaultOp: string) => ({
        vault_op: vaultOp,
        summary: { operation: 'app-policy', handle, measurement: 'aa', policy_version: 1, nonce, exp },
    });

    it('shows a vault operation as checking until its check is in', () => {
        expect(vaultCheckFor(req('promote'), {})).toEqual({ kind: 'checking' });
        const done: VaultCheck = { kind: 'unreachable' };
        expect(vaultCheckFor(req('promote'), { op: done })).toBe(done);
    });

    it('recomputes an app policy under its own binding: none when it holds, a mismatch when not', () => {
        const op = computeVaultOp(handle, 'aa', 1, nonce, exp);
        expect(vaultCheckFor(appPolicy(op), {})).toBeUndefined();
        expect(vaultCheckFor(appPolicy('f'.repeat(64)), {})).toEqual({ kind: 'mismatch' });
    });

    it('never takes a stored check for an app approval', () => {
        expect(vaultCheckFor(appPolicy('f'.repeat(64)), { ['f'.repeat(64)]: { kind: 'ok', release } })).toEqual({ kind: 'mismatch' });
    });
});

describe('needsVaultCheck', () => {
    it('is for every operation but an app policy or recovery', () => {
        for (const op of ['promote', 'export', 'reshare', 'update_policy', 'update_policy_from', 'create', 'delete', 'delete_after', 'other']) {
            expect(needsVaultCheck(req(op))).toBe(true);
        }
        expect(needsVaultCheck(req('app-policy'))).toBe(false);
        expect(needsVaultCheck(req('app-recovery'))).toBe(false);
    });
});

describe('isSettledCheck and checkAllowsApproval', () => {
    it('settles only an approvable or a mismatched check', () => {
        expect(isSettledCheck({ kind: 'ok', release })).toBe(true);
        expect(isSettledCheck({ kind: 'mismatch' })).toBe(true);
        expect(isSettledCheck({ kind: 'checking' })).toBe(false);
        expect(isSettledCheck({ kind: 'unreachable' })).toBe(false);
        expect(isSettledCheck({ kind: 'unpublished', build: 'b' })).toBe(false);
    });

    it('allows Approve only with a passed check, or none', () => {
        expect(checkAllowsApproval(undefined)).toBe(true);
        expect(checkAllowsApproval({ kind: 'ok', release })).toBe(true);
        expect(checkAllowsApproval({ kind: 'checking' })).toBe(false);
        expect(checkAllowsApproval({ kind: 'mismatch' })).toBe(false);
    });
});
