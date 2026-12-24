// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));
jest.mock('@/services/vault-approval-check', () => ({
    ...jest.requireActual('@/services/vault-approval-check'),
    checkVaultApproval: jest.fn(),
    releaseVerdict: jest.fn(),
}));
jest.mock('@/services/vault-reshare', () => ({
    ...jest.requireActual('@/services/vault-reshare'),
    checkReshare: jest.fn(),
    vaultReleaseFor: jest.fn(),
    devVaultReleaseFor: jest.fn(),
}));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => 'as') }));
jest.mock('../../modules/native-ratls/src/index', () => ({ verifyQuote: jest.fn(), RaTlsError: class extends Error {} }));
jest.mock('@/services/vault-dev-check', () => ({
    ...jest.requireActual('@/services/vault-dev-check'),
    verifyDevGroup: jest.fn(),
}));
jest.mock('@/services/holder-store', () => ({ holderApprovalStands: jest.fn() }));

import { holderApprovalStands } from '@/services/holder-store';
import { checkVaultApproval, releaseVerdict } from '@/services/vault-approval-check';
import { implicitBillingId, PROD_AUDIENCE, TEST_AUDIENCE, verifyDevGroup } from '@/services/vault-dev-check';
import { checkReshare, devVaultReleaseFor, vaultReleaseFor } from '@/services/vault-reshare';
import {
    checkAllowsApproval,
    checkVaultRequest,
    isSettledCheck,
    needsVaultCheck,
    vaultCheckFor,
    type VaultCheck,
} from '@/services/vault-request-check';

const NOW = 1_800_000_000;
const PROD_BILLING = implicitBillingId(PROD_AUDIENCE);
const TEST_BILLING = implicitBillingId(TEST_AUDIENCE);
const release = { version: 'v0.42.0', url: 'https://example.test/release' };
const req = (operation: string, extra: Record<string, unknown> = {}) => ({
    vault_op: 'op',
    summary: { operation, handle: 'app/abc/storage-kek/v1', measurement: 'aa', ...extra },
});

beforeEach(() => {
    (checkVaultApproval as jest.Mock).mockReset();
    (releaseVerdict as jest.Mock).mockReset();
    (checkReshare as jest.Mock).mockReset();
    (vaultReleaseFor as jest.Mock).mockReset();
    (devVaultReleaseFor as jest.Mock).mockReset();
    (verifyDevGroup as jest.Mock).mockReset();
    (holderApprovalStands as jest.Mock).mockReset();
});

describe('checkVaultRequest', () => {
    it('refuses a request whose binding does not hold, and asks nothing of GitHub', async () => {
        (checkVaultApproval as jest.Mock).mockReturnValue(null);
        await expect(checkVaultRequest(req('promote'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(checkVaultApproval).toHaveBeenCalledWith('op', expect.objectContaining({ operation: 'promote' }), NOW);
        expect(releaseVerdict).not.toHaveBeenCalled();
    });

    it('passes a bound request on a published release, with what it binds', async () => {
        (checkVaultApproval as jest.Mock).mockReturnValue({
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
        expect(releaseVerdict).toHaveBeenCalledWith(['b1'], { hint: 'vault-v0.42.0', billingIds: ['bill'] });
    });

    it('takes no release hint that is not a string', async () => {
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [] });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'unreachable' });
        await expect(checkVaultRequest(req('export', { vault_release: 7 }), NOW)).resolves.toEqual({ kind: 'unreachable' });
        expect(releaseVerdict).toHaveBeenCalledWith(['b1'], { hint: undefined, billingIds: [] });
    });

    it('checks a key renewal against its resharing context and its binding', async () => {
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a', 'b', 'c'], threshold: 2 });
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'reshare', members: ['m1'], builds: ['old'], billingIds: [PROD_BILLING] });
        (vaultReleaseFor as jest.Mock).mockResolvedValue(release);
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({
            kind: 'ok',
            release,
            quorum: { vaults: 3, threshold: 2 },
        });
        expect(vaultReleaseFor).toHaveBeenCalledWith('mr');
        expect(devVaultReleaseFor).not.toHaveBeenCalled();
        expect(verifyDevGroup).not.toHaveBeenCalled();
    });

    describe('a key renewal and the platform of its vaults', () => {
        const identities = [{ member_id: 'm1' }];
        const devRelease = { ...release, dev: true as const };
        beforeEach(() => {
            (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a', 'b'], threshold: 2 });
        });
        const bound = (billingIds: string[]) =>
            (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'reshare', members: ['m1'], builds: ['old'], billingIds });

        it('refuses a production build for vaults whose billing id says the test platform, even unverified', async () => {
            bound([TEST_BILLING]);
            (vaultReleaseFor as jest.Mock).mockResolvedValue(release);
            await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'crossPlatform' });
            bound([PROD_BILLING, TEST_BILLING]);
            await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'crossPlatform' });
        });

        it('accepts a dev build only for a group verified on the test platform, and says it is a dev build', async () => {
            bound([TEST_BILLING]);
            (vaultReleaseFor as jest.Mock).mockResolvedValue(null);
            (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
            (verifyDevGroup as jest.Mock).mockResolvedValue({ kind: 'ok' });
            await expect(checkVaultRequest(req('reshare', { member_identities: identities }), NOW)).resolves.toEqual({
                kind: 'ok',
                release: devRelease,
                quorum: { vaults: 2, threshold: 2 },
            });
            expect(devVaultReleaseFor).toHaveBeenCalledWith('mr');
            expect(verifyDevGroup).toHaveBeenCalledWith(['m1'], identities);
        });

        it('refuses a dev build for a group not verified on the test platform, whatever its billing ids say', async () => {
            for (const ids of [[TEST_BILLING], [PROD_BILLING], []]) {
                bound(ids);
                (vaultReleaseFor as jest.Mock).mockResolvedValue(null);
                (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
                (verifyDevGroup as jest.Mock).mockResolvedValue({ kind: 'refused' });
                await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'crossPlatform' });
            }
        });

        it('says it could not check, never approves, when the quotes or GitHub cannot be reached', async () => {
            bound([TEST_BILLING]);
            (vaultReleaseFor as jest.Mock).mockResolvedValue(null);
            (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
            (verifyDevGroup as jest.Mock).mockResolvedValue({ kind: 'unreachable' });
            await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'unreachable' });
            (devVaultReleaseFor as jest.Mock).mockRejectedValue(new Error('offline'));
            await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'unreachable' });
            (vaultReleaseFor as jest.Mock).mockRejectedValue(new Error('offline'));
            (devVaultReleaseFor as jest.Mock).mockResolvedValue(null);
            await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'unreachable' });
        });

        it('calls a build in neither list unpublished, and asks for no quote', async () => {
            bound([TEST_BILLING]);
            (vaultReleaseFor as jest.Mock).mockResolvedValue(null);
            (devVaultReleaseFor as jest.Mock).mockResolvedValue(null);
            await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'unpublished', build: 'mr' });
            expect(verifyDevGroup).not.toHaveBeenCalled();
        });
    });

    it('refuses a key renewal whose context or binding does not hold', async () => {
        (checkReshare as jest.Mock).mockReturnValue(null);
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'reshare' });
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: [], threshold: 1 });
        (checkVaultApproval as jest.Mock).mockReturnValue(null);
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(releaseVerdict).not.toHaveBeenCalled();
    });

    it("refuses a holder approval that is not this phone's to give, and asks nothing of GitHub", async () => {
        const holder = { holderId: 'ab'.repeat(32), holderHead: 'cd'.repeat(32) };
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [], holder });
        (holderApprovalStands as jest.Mock).mockResolvedValue(false);
        await expect(checkVaultRequest(req('export'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(holderApprovalStands).toHaveBeenCalledWith(holder.holderId, holder.holderHead);
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a'], threshold: 1 });
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'reshare', builds: ['mr'], holder });
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'mismatch' });
        expect(releaseVerdict).not.toHaveBeenCalled();
    });

    it("checks this phone's holder approval as any other", async () => {
        const holder = { holderId: 'ab'.repeat(32), holderHead: 'cd'.repeat(32) };
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [], holder });
        (holderApprovalStands as jest.Mock).mockResolvedValue(true);
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'ok', release });
        await expect(checkVaultRequest(req('export'), NOW)).resolves.toMatchObject({ kind: 'ok', release });
    });

    it('asks nothing of the holder record for an issuer approval', async () => {
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'export', builds: ['b1'], billingIds: [] });
        (releaseVerdict as jest.Mock).mockResolvedValue({ kind: 'ok', release });
        await checkVaultRequest(req('export'), NOW);
        expect(holderApprovalStands).not.toHaveBeenCalled();
    });

    it('passes on a refused release verdict as it is', async () => {
        (checkReshare as jest.Mock).mockReturnValue({ mrenclave: 'mr', vaults: ['a'], threshold: 1 });
        (checkVaultApproval as jest.Mock).mockReturnValue({ op: 'reshare', members: ['m1'], builds: ['old'], billingIds: [] });
        (vaultReleaseFor as jest.Mock).mockResolvedValue(null);
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(null);
        await expect(checkVaultRequest(req('reshare'), NOW)).resolves.toEqual({ kind: 'unpublished', build: 'mr' });
    });
});

describe('vaultCheckFor', () => {
    it('shows a vault operation as checking until its check is in', () => {
        expect(vaultCheckFor(req('promote'), {})).toEqual({ kind: 'checking' });
        const done: VaultCheck = { kind: 'unreachable' };
        expect(vaultCheckFor(req('promote'), { op: done })).toBe(done);
    });

    it('never takes a stored check for an app approval that does not recompute', () => {
        const appPolicy = { vault_op: 'f'.repeat(64), summary: { operation: 'app_policy', handle: 'app:abcd:policy', measurement: 'aa', policy_version: 1 } };
        expect(vaultCheckFor(appPolicy, { ['f'.repeat(64)]: { kind: 'ok', release } })).toEqual({ kind: 'mismatch' });
    });
});

describe('needsVaultCheck', () => {
    it('is for every operation but an app policy or recovery', () => {
        for (const op of ['promote', 'export', 'reshare', 'update_policy', 'update_policy_from', 'create', 'delete', 'delete_after', 'other']) {
            expect(needsVaultCheck(req(op))).toBe(true);
        }
        expect(needsVaultCheck(req('app_policy'))).toBe(false);
        expect(needsVaultCheck(req('app_recovery'))).toBe(false);
        // The first form is a vault operation now, and the vault check refuses it.
        expect(needsVaultCheck(req('app-policy'))).toBe(true);
    });
});

describe('isSettledCheck and checkAllowsApproval', () => {
    it('settles only an approvable or a mismatched check', () => {
        expect(isSettledCheck({ kind: 'ok', release })).toBe(true);
        expect(isSettledCheck({ kind: 'mismatch' })).toBe(true);
        expect(isSettledCheck({ kind: 'crossPlatform' })).toBe(true);
        expect(checkAllowsApproval({ kind: 'crossPlatform' })).toBe(false);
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
