// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A vault approval names the app its signed handle belongs to, and a request
 * whose display context names another app is not approvable.
 */

import { namesAnotherApp, provenanceTarget } from '../services/vault-approval-batch';

const APP = '02104572ca2f41e8ae2d24c0294e6f5e';
const OTHER = 'cf7a0d585468416884c341ebe0ce4025';
const KEY = `apps.privasys.org/${APP}/data/c5144d4b012d351cc3538d2fcda87f88/mek/v15`;

describe('namesAnotherApp', () => {
    it('is true when the context names another app than the handle', () => {
        expect(namesAnotherApp({ handle: KEY, app_id: OTHER })).toBe(true);
        expect(namesAnotherApp({ handle: `app:${APP}:policy`, app_id: OTHER })).toBe(true);
    });

    it('is false when it names the handle’s app, dashed or not, in any case', () => {
        const dashed = '02104572-ca2f-41e8-ae2d-24c0294e6f5e';
        for (const app_id of [APP, dashed, dashed.toUpperCase()]) expect(namesAnotherApp({ handle: KEY, app_id })).toBe(false);
    });

    it('is false without a context app id, or for a handle naming no app', () => {
        expect(namesAnotherApp({ handle: KEY })).toBe(false);
        expect(namesAnotherApp({ handle: KEY, app_id: '' })).toBe(false);
        expect(namesAnotherApp({ handle: 'something-else', app_id: OTHER })).toBe(false);
    });
});

describe('provenanceTarget', () => {
    const promote = (handle: string, over: Record<string, unknown> = {}) => ({ operation: 'promote', handle, version_id: 'v7', ...over });

    it('is the app the signed handle belongs to, never the initiator’s app_id', () => {
        expect(provenanceTarget(promote(KEY, { app_id: OTHER }))).toEqual({ appId: '02104572-ca2f-41e8-ae2d-24c0294e6f5e', versionId: 'v7' });
    });

    it('is nothing for a handle that names no app, whatever app_id says', () => {
        for (const handle of ['vaults/abc/manager-key', 'users/u1/drive', 'something-else']) {
            expect(provenanceTarget(promote(handle, { app_id: OTHER }))).toBeNull();
        }
    });

    it('is nothing for another operation or without a version', () => {
        expect(provenanceTarget({ operation: 'export', handle: KEY, version_id: 'v7' })).toBeNull();
        expect(provenanceTarget(promote(KEY, { version_id: undefined }))).toBeNull();
        expect(provenanceTarget(promote(KEY, { version_id: '' }))).toBeNull();
    });
});
