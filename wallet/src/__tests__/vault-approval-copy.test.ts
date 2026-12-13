// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// The dev-build check reaches the native module (vault-dev-check): mocked here.
jest.mock('../../modules/native-ratls/src/index', () => ({ verifyQuote: jest.fn(), RaTlsError: class extends Error {} }));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async () => null),
    setItemAsync: jest.fn(async () => undefined),
    deleteItemAsync: jest.fn(async () => undefined),
}));

import { vaultApprovalCopy } from '@/services/vault-approval-copy';

describe('vaultApprovalCopy', () => {
    it.each([
        ['export', 'approveKeyExport', 'explainExport'],
        ['app-policy', 'approveOperation', 'explainOther'],
        ['reshare', 'approveReshare', 'explainReshare'],
        ['update_policy', 'approveOperation', 'explainOther'],
        ['update_policy_from', 'approveKeyRules', 'explainKeyRules'],
        ['create', 'approveKeyCreate', 'explainKeyCreate'],
        ['delete', 'approveKeyDelete', 'explainKeyDelete'],
        ['delete_after', 'approveOldKeyDelete', 'explainOldKeyDelete'],
        ['app-recovery', 'approveOperation', 'explainOther'],
        ['something-new', 'approveOperation', 'explainOther'],
        ['constructor', 'approveOperation', 'explainOther'],
        ['__proto__', 'approveOperation', 'explainOther'],
    ])('names %s with its own keys', (operation, title, explain) => {
        expect(vaultApprovalCopy({ operation })).toEqual({ title: `vaultApprovals.${title}`, explain: `vaultApprovals.${explain}` });
        // Only a promote says it differently for a named app.
        expect(vaultApprovalCopy({ operation, app_name: 'Drive' })).toEqual({
            title: `vaultApprovals.${title}`,
            explain: `vaultApprovals.${explain}`,
        });
    });

    it('explains a promote by whether the request names its app', () => {
        expect(vaultApprovalCopy({ operation: 'promote' })).toEqual({
            title: 'vaultApprovals.approveNewVersion',
            explain: 'vaultApprovals.explainPromoteEnclave',
        });
        expect(vaultApprovalCopy({ operation: 'promote', app_name: '' }).explain).toBe('vaultApprovals.explainPromoteEnclave');
        expect(vaultApprovalCopy({ operation: 'promote', app_name: 'Drive' })).toEqual({
            title: 'vaultApprovals.approveNewVersion',
            explain: 'vaultApprovals.explainPromoteApp',
        });
    });

    it('uses only keys the British English locale has', () => {
        const en = require('@/i18n/locales/en-GB.json');
        const ops = ['promote', 'export', 'app-policy', 'reshare', 'update_policy', 'update_policy_from', 'create', 'delete', 'delete_after', 'other'];
        for (const operation of ops) {
            for (const appName of [undefined, 'Drive']) {
                const { title, explain } = vaultApprovalCopy({ operation, app_name: appName });
                for (const key of [title, explain]) {
                    const [ns, k] = key.split('.');
                    expect(typeof en[ns]?.[k]).toBe('string');
                }
            }
        }
    });
});
