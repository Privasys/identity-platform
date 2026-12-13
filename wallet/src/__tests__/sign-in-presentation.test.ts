// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in that asks for verifier credentials: the Face ID only when there is
 * something to present, the claims the holder approved, and always "none"
 * rather than nothing, so privasys.id never waits in vain.
 */

jest.mock('../services/credential-reset', () => ({ openStoreChecked: jest.fn(async () => 'ready'), deregisterPending: jest.fn(async () => true) }));
jest.mock('../services/oid4vp', () => ({
    findPresentable: jest.fn(),
    buildPresentation: jest.fn(async () => ({ 'verified-attributes': [{}] })),
    postPresentation: jest.fn(async () => undefined),
    HolderWindow: { open: jest.fn(async () => ({ openedBy: 'sign-in', at: 1 })) },
}));

import { readFileSync } from 'fs';
import { join } from 'path';

import { buildPresentation, findPresentable, HolderWindow, postPresentation } from '../services/oid4vp';
import { preparePresentation, sendPresentation } from '../services/sign-in-presentation';
import { deregisterPending } from '../services/credential-reset';

const request = { clientId: 'app-1', nonce: 'n'.repeat(43), vct: ['v'], claims: ['email', 'name'] };
const presentable = { entry: { id: 'c1' }, claims: [{ name: 'email', value: 'a@b' }] } as never;

beforeEach(() => jest.clearAllMocks());

describe('before the passkey', () => {
    it('asks for no Face ID when there is nothing to present', async () => {
        (findPresentable as jest.Mock).mockResolvedValue(null);
        expect(await preparePresentation(request, 'p', 'c')).toEqual({ request, presentable: null, window: null });
        expect(HolderWindow.open).not.toHaveBeenCalled();
    });

    it('opens the sign-in\'s window when there is', async () => {
        (findPresentable as jest.Mock).mockResolvedValue(presentable);
        const p = await preparePresentation(request, 'p', 'c');
        expect(HolderWindow.open).toHaveBeenCalledWith('p', 'c');
        expect(p.presentable).toBe(presentable);
        expect(p.window).not.toBeNull();
    });

    it('never throws: a failure means nothing to present', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        (findPresentable as jest.Mock).mockRejectedValue(new Error('locked'));
        expect(await preparePresentation(request, 'p', 'c')).toEqual({ request, presentable: null, window: null });
        warn.mockRestore();
    });
});

describe('after the passkey', () => {
    const prepared = { request, presentable, window: { openedBy: 'sign-in', at: 1 } as never };

    it('presents only the claims the holder approved, among those asked', async () => {
        expect(await sendPresentation(prepared, 'tok', 's1', new Set(['name', 'phone_number']))).toBe('presented');
        expect(buildPresentation).toHaveBeenCalledWith(request, presentable, ['name'], prepared.window);
        expect(postPresentation).toHaveBeenCalledWith('tok', 's1', expect.objectContaining({ clientId: 'app-1' }));
    });

    it.each<[string, object, ReadonlySet<string> | null]>([
        ['nothing to present', { presentable: null }, new Set(['email'])],
        ['no Face ID', { window: null }, new Set(['email'])],
        ['nothing approved', {}, null],
        ['no approved claim asked for', {}, new Set(['phone_number'])],
    ])('sends "none" with %s', async (_n, over, approved) => {
        expect(await sendPresentation({ ...prepared, ...over } as never, 'tok', 's1', approved)).toBe('none');
        expect(postPresentation).toHaveBeenCalledWith('tok', 's1', { none: true });
        expect(buildPresentation).not.toHaveBeenCalled();
    });

    it('sends "none" when building or sending the presentation fails', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        (buildPresentation as jest.Mock).mockRejectedValueOnce(new Error('gone'));
        expect(await sendPresentation(prepared, 'tok', 's1', new Set(['email']))).toBe('none');
        expect(postPresentation).toHaveBeenLastCalledWith('tok', 's1', { none: true });
        warn.mockRestore();
    });
});

describe('the sign-in', () => {
    const src = readFileSync(join(__dirname, '../routes/connect.tsx'), 'utf8');

    it('prepares before each passkey ceremony, asks f5=1, and sends on the session it opened', () => {
        expect([...src.matchAll(/await preparePresentation\(payload\.presentationRequest,/g)]).toHaveLength(2);
        expect(src).toMatch(/f5: !!presentation \}/);
        expect(src).toMatch(/payload\.deviceCard\?\.binding,\s*!!presentation,/);
        expect([...src.matchAll(/await sendPresentation\(presentation, result\.sessionToken, payload\.sessionId, approvedAttrsRef\.current\)/g)]).toHaveLength(2);
        // Before the ceremony in each: the Face ID covers the passkey too.
        const auth = src.slice(src.indexOf('const doAuthenticate'));
        expect(auth.indexOf('preparePresentation')).toBeLessThan(auth.indexOf('fido2.authenticate('));
        const reg = src.slice(src.indexOf('const doRegister'));
        expect(reg.indexOf('preparePresentation')).toBeLessThan(reg.indexOf('result = await registerOnce()'));
    });
});

describe('revoke before reissue', () => {
    it('presents nothing while a deregistration after a store reset is still owed', async () => {
        (deregisterPending as jest.Mock).mockResolvedValueOnce(false);
        const prepared = { request, presentable, window: { openedBy: 'sign-in', at: 1 } as never };
        expect(await sendPresentation(prepared, 'tok', 's1', new Set(['email']))).toBe('none');
        expect(deregisterPending).toHaveBeenCalledWith('tok');
        expect(buildPresentation).not.toHaveBeenCalled();
        expect(postPresentation).toHaveBeenCalledWith('tok', 's1', { none: true });
    });
});
