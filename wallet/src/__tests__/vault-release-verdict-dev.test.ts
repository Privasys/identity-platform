// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The release verdict for a single approval or a batch, when the vaults' build
 * is a release's dev build: named, as a dev build, only for vaults the
 * attestation servers confirm are on the test platform; refused as before for
 * a production group; an unknown build refused either way.
 */

jest.mock('@/services/vault-reshare', () => ({ vaultReleaseFor: jest.fn(), devVaultReleaseFor: jest.fn() }));
jest.mock('@/services/vault-dev-check', () => ({ verifyDevGroup: jest.fn() }));
jest.mock('@/services/platforms', () => ({ billingPlatform: jest.fn(async () => ({ kind: 'named', domain: 'test.privasys.org' })) }));
jest.mock('@/utils/storage', () => ({ getItemAsync: jest.fn(async () => null), setItemAsync: jest.fn(), deleteItemAsync: jest.fn() }));

import { releaseVerdict } from '@/services/vault-approval-check';
import { verifyDevGroup } from '@/services/vault-dev-check';
import type { VaultIdentity } from '@/services/vault-identity';
import { devVaultReleaseFor, vaultReleaseFor } from '@/services/vault-reshare';

const DEV = 'ab8d7944a54967ea1233cc1a8b4b46506fb783337ea258cdb869b553dde1e0a0';
const devRelease = { version: 'v0.62.1', url: 'https://github.com/Privasys/enclave-vaults/releases/tag/vault-v0.62.1', dev: true as const };
const members = ['m1', 'm2'];
const identities = [{ member_id: 'm1' }, { member_id: 'm2' }] as unknown as VaultIdentity[];

beforeEach(() => {
    (vaultReleaseFor as jest.Mock).mockReset().mockResolvedValue(null);
    (devVaultReleaseFor as jest.Mock).mockReset();
    (verifyDevGroup as jest.Mock).mockReset();
});

describe('a dev build in a single approval or a batch', () => {
    it('is named, as a dev build, for vaults confirmed on the test platform', async () => {
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
        (verifyDevGroup as jest.Mock).mockResolvedValue({ kind: 'ok' });
        const v = await releaseVerdict([DEV], { billingIds: ['bill'], members, identities });
        expect(v).toEqual({ kind: 'ok', release: devRelease, platform: { kind: 'named', domain: 'test.privasys.org' } });
        expect(verifyDevGroup).toHaveBeenCalledWith(members, identities);
    });

    it('is refused, as before, for vaults not confirmed on the test platform (a production group)', async () => {
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
        (verifyDevGroup as jest.Mock).mockResolvedValue({ kind: 'refused' });
        await expect(releaseVerdict([DEV], { billingIds: ['bill'], members, identities })).resolves.toEqual({ kind: 'unpublished', build: DEV });
    });

    it('is refused when the approval names no vaults to confirm', async () => {
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
        await expect(releaseVerdict([DEV], {})).resolves.toEqual({ kind: 'unpublished', build: DEV });
        await expect(releaseVerdict([DEV], { members: [], identities })).resolves.toEqual({ kind: 'unpublished', build: DEV });
        expect(devVaultReleaseFor).not.toHaveBeenCalled();
        expect(verifyDevGroup).not.toHaveBeenCalled();
    });

    it('could not be checked when the quotes or GitHub cannot be reached', async () => {
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(devRelease);
        (verifyDevGroup as jest.Mock).mockResolvedValue({ kind: 'unreachable' });
        await expect(releaseVerdict([DEV], { members, identities })).resolves.toEqual({ kind: 'unreachable' });
        (devVaultReleaseFor as jest.Mock).mockRejectedValue(new Error('offline'));
        await expect(releaseVerdict([DEV], { members, identities })).resolves.toEqual({ kind: 'unreachable' });
    });
});

describe('an unknown build', () => {
    it('is refused, with or without vaults to confirm, and no quote is asked for', async () => {
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(null);
        const unknown = 'cd'.repeat(32);
        await expect(releaseVerdict([unknown], { members, identities })).resolves.toEqual({ kind: 'unpublished', build: unknown });
        await expect(releaseVerdict([unknown], {})).resolves.toEqual({ kind: 'unpublished', build: unknown });
        expect(verifyDevGroup).not.toHaveBeenCalled();
    });
});

describe('a production build', () => {
    it('is named as before, never looked up as a dev build', async () => {
        const prod = { version: 'v0.62.1', url: 'u' };
        (vaultReleaseFor as jest.Mock).mockResolvedValue(prod);
        await expect(releaseVerdict(['ef'.repeat(32)], { members, identities })).resolves.toEqual({ kind: 'ok', release: prod });
        expect(devVaultReleaseFor).not.toHaveBeenCalled();
    });
});
