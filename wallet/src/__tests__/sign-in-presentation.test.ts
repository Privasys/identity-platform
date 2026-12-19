// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A sign-in that asks for verifier credentials: the Face ID only when there is
 * something to present, the claims the holder approved, and always "none"
 * rather than nothing, so privasys.id never waits in vain.
 */

jest.mock('../services/credential-reset', () => ({ openStoreChecked: jest.fn(async () => 'ready'), deregisterPending: jest.fn(async () => true) }));
jest.mock('../services/credential-pool', () => ({ fillPoolForValue: jest.fn(async () => false) }));
jest.mock('../services/oid4vp', () => ({
    findPresentable: jest.fn(),
    buildPresentation: jest.fn(async () => ({ 'verified-attributes': [{}] })),
    postPresentation: jest.fn(async () => undefined),
    HolderWindow: { open: jest.fn(async () => ({ openedBy: 'sign-in', at: 1 })) },
}));

import { readFileSync } from 'fs';
import { join } from 'path';

import { buildPresentation, findPresentable, HolderWindow, postPresentation } from '../services/oid4vp';
import { fillPoolForValue } from '../services/credential-pool';
import { chosenClaimValues, preparePresentation, sendPresentation } from '../services/sign-in-presentation';
import { deregisterPending } from '../services/credential-reset';

const request = { clientId: 'app-1', nonce: 'n'.repeat(43), vct: ['v'], claims: ['email', 'name'] };
const presentable = { entry: { id: 'c1' }, claims: [{ name: 'email', value: 'a@b' }] } as never;

beforeEach(() => jest.clearAllMocks());

const chosen = { email: 'a@b' };

let quiet: jest.SpyInstance;
beforeEach(() => (quiet = jest.spyOn(console, 'log').mockImplementation(() => undefined)));
afterEach(() => quiet.mockRestore());

describe('the values the holder chose', () => {
    it('are the approved claims asked for, with a value', () => {
        const valueOf = (c: string) => ({ email: 'a@b', name: '' } as Record<string, string>)[c];
        expect(chosenClaimValues(request, new Set(['email', 'name', 'phone_number']), valueOf)).toEqual({ email: 'a@b' });
        expect(chosenClaimValues(request, null, valueOf)).toEqual({});
    });
});

describe('before the passkey', () => {
    it('asks for no Face ID, and fills nothing, when the holder shares none of the claims', async () => {
        const p = await preparePresentation(request, {}, 'p', 'c');
        expect(p.presentable).toBeNull();
        expect(findPresentable).not.toHaveBeenCalled();
        expect(fillPoolForValue).not.toHaveBeenCalled();
        expect(HolderWindow.open).not.toHaveBeenCalled();
    });

    it('looks for the chosen values only', async () => {
        (findPresentable as jest.Mock).mockResolvedValue(presentable);
        await preparePresentation(request, chosen, 'p', 'c');
        expect(findPresentable).toHaveBeenCalledWith(request, undefined, chosen);
    });

    it('asks for credentials from the kept check when it holds none, then looks again', async () => {
        (findPresentable as jest.Mock).mockResolvedValueOnce(null).mockResolvedValueOnce(presentable);
        (fillPoolForValue as jest.Mock).mockResolvedValueOnce(true);
        const p = await preparePresentation(request, chosen, 'p', 'c');
        expect(fillPoolForValue).toHaveBeenCalledWith('email', 'a@b');
        expect(p.presentable).toBe(presentable);
        expect(HolderWindow.open).toHaveBeenCalledWith('p', 'c');
    });

    it('does not fill again within the hour when the credentials issued still match nothing chosen', async () => {
        const mine = { email: 'unmatched@b.example' };
        (findPresentable as jest.Mock).mockResolvedValue(null);
        (fillPoolForValue as jest.Mock).mockResolvedValueOnce(true);
        const first = await preparePresentation(request, mine, 'p', 'c');
        expect(first.why).toMatch(/issued, but none holds/);
        await preparePresentation(request, mine, 'p', 'c');
        expect(fillPoolForValue).toHaveBeenCalledTimes(1);
        expect(HolderWindow.open).not.toHaveBeenCalled();
    });

    it('asks for no Face ID when nothing could be issued either, and says why', async () => {
        (findPresentable as jest.Mock).mockResolvedValue(null);
        const p = await preparePresentation(request, chosen, 'p', 'c');
        expect(p).toEqual({ request, presentable: null, window: null, why: expect.stringContaining('email') });
        expect(HolderWindow.open).not.toHaveBeenCalled();
    });

    it('opens the sign-in\'s window when there is something', async () => {
        (findPresentable as jest.Mock).mockResolvedValue(presentable);
        const p = await preparePresentation(request, chosen, 'p', 'c');
        expect(fillPoolForValue).not.toHaveBeenCalled();
        expect(HolderWindow.open).toHaveBeenCalledWith('p', 'c');
        expect(p.presentable).toBe(presentable);
        expect(p.window).not.toBeNull();
    });

    it('has nothing to present when the holder declines the Face ID', async () => {
        (findPresentable as jest.Mock).mockResolvedValue(presentable);
        (HolderWindow.open as jest.Mock).mockResolvedValueOnce(null);
        const p = await preparePresentation(request, chosen, 'p', 'c');
        expect(p.presentable).toBeNull();
        expect(p.why).toMatch(/declined/);
    });

    it('never throws: a failure means nothing to present', async () => {
        (findPresentable as jest.Mock).mockRejectedValue(new Error('locked'));
        expect(await preparePresentation(request, chosen, 'p', 'c')).toEqual({ request, presentable: null, window: null, why: 'locked' });
    });
});

describe('after the passkey', () => {
    const prepared = { request, presentable, window: { openedBy: 'sign-in', at: 1 } as never };

    it('presents the claims the credential holds for the chosen values, if still approved', async () => {
        expect(await sendPresentation(prepared, 'tok', 's1', new Set(['email', 'name']))).toBe('presented');
        expect(buildPresentation).toHaveBeenCalledWith(request, presentable, ['email'], prepared.window);
        expect(postPresentation).toHaveBeenCalledWith('tok', 's1', expect.objectContaining({ clientId: 'app-1' }));
    });

    it.each<[string, object, ReadonlySet<string> | null]>([
        ['nothing to present', { presentable: null }, new Set(['email'])],
        ['no Face ID', { window: null }, new Set(['email'])],
        ['nothing approved', {}, null],
        ['no approved claim the credential holds', {}, new Set(['name'])],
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
        expect([...src.matchAll(/await preparePresentation\(payload\.presentationRequest, chosenForPresentation\(payload\.presentationRequest\),/g)]).toHaveLength(2);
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
