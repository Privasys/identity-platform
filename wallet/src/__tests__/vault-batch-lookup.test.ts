// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('../services/app-resolve', () => ({ resolveApp: jest.fn() }));
jest.mock('../services/release-provenance', () => ({ fetchReleaseProvenance: jest.fn(), publicApiGet: jest.fn() }));

import { resolveApp } from '../services/app-resolve';
import { fetchReleaseProvenance, publicApiGet } from '../services/release-provenance';
import { lookupVaultBatchAppName, lookupVaultBatchHost, lookupVaultBatchVersion } from '../services/vault-batch-lookup';

const hex = '0123456789abcdef0123456789abcdef';
const dashed = '01234567-89ab-cdef-0123-456789abcdef';

describe('lookupVaultBatchAppName', () => {
    beforeEach(() => {
        (publicApiGet as jest.Mock).mockReset();
        (publicApiGet as jest.Mock).mockResolvedValue(null);
    });

    it('names an app not deployed yet, from the name lookup by its full id', async () => {
        (publicApiGet as jest.Mock).mockResolvedValue({ app_id: dashed, name: 'rt', display_name: 'New app', deployed: false });
        await expect(lookupVaultBatchAppName(hex)).resolves.toBe('New app');
        expect(publicApiGet).toHaveBeenCalledWith(`/api/v1/apps/${dashed}/name`);
        expect(resolveApp).not.toHaveBeenCalled();
    });

    it('ignores a name lookup about another app, and does not take it from resolve either', async () => {
        (publicApiGet as jest.Mock).mockResolvedValue({ app_id: 'ffffffff-89ab-cdef-0123-456789abcdef', display_name: 'Other' });
        (resolveApp as jest.Mock).mockResolvedValue({ app_id: 'ffffffff-89ab-cdef-0123-456789abcdef', display_name: 'Other' });
        await expect(lookupVaultBatchAppName(hex)).resolves.toBeNull();
    });

    it('names the app the handle identifies', async () => {
        (resolveApp as jest.Mock).mockResolvedValue({ app_id: dashed, name: 'drive', display_name: 'Drive' });
        await expect(lookupVaultBatchAppName(hex)).resolves.toBe('Drive');
    });

    it('ignores an answer about another app', async () => {
        (resolveApp as jest.Mock).mockResolvedValue({ app_id: 'ffffffff-89ab-cdef-0123-456789abcdef', name: 'other', display_name: 'Other' });
        await expect(lookupVaultBatchAppName(hex)).resolves.toBeNull();
    });

    it('names nothing when the control plane cannot be reached', async () => {
        (resolveApp as jest.Mock).mockRejectedValue(new Error('offline'));
        await expect(lookupVaultBatchAppName(hex)).resolves.toBeNull();
    });
});

describe('lookupVaultBatchHost', () => {
    beforeEach(() => (publicApiGet as jest.Mock).mockReset());

    it('names the host the handle identifies, by its public route', async () => {
        (publicApiGet as jest.Mock).mockResolvedValue({ id: dashed, name: 'm1', region: 'eu-west', os_release_tag: 'v1.2.3', country: '' });
        await expect(lookupVaultBatchHost(hex)).resolves.toEqual({ name: 'm1', region: 'eu-west', country: undefined, release: 'v1.2.3' });
        expect(publicApiGet).toHaveBeenCalledWith(`/api/v1/enclaves/${dashed}/public`);
    });

    it('ignores an answer about another host', async () => {
        (publicApiGet as jest.Mock).mockResolvedValue({ id: 'ffffffff-89ab-cdef-0123-456789abcdef', name: 'm2' });
        await expect(lookupVaultBatchHost(hex)).resolves.toBeNull();
    });

    it('asks nothing for an id that is not one', async () => {
        await expect(lookupVaultBatchHost('not-an-id')).resolves.toBeNull();
        expect(publicApiGet).not.toHaveBeenCalled();
    });
});

describe('lookupVaultBatchVersion', () => {
    it('asks for the version under the app id from the handle', async () => {
        (fetchReleaseProvenance as jest.Mock).mockResolvedValue({ version: { label: 'v2' } });
        await expect(lookupVaultBatchVersion(hex, 'ver')).resolves.toEqual({ version: { label: 'v2' } });
        expect(fetchReleaseProvenance).toHaveBeenCalledWith(dashed, 'ver');
    });

    it('says nothing when the control plane cannot be reached', async () => {
        (fetchReleaseProvenance as jest.Mock).mockRejectedValue(new Error('offline'));
        await expect(lookupVaultBatchVersion(hex, 'ver')).resolves.toBeNull();
    });
});
