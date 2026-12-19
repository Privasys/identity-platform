// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Presenting a verifier credential at a sign-in: privasys.id's request read
 * strictly, the credential chosen, only the chosen claims disclosed, the KB-JWT
 * bound to the presentation (sd_hash) and signed only within the sign-in's own
 * Face ID, and the credential given to the app once presented.
 */

jest.mock('../services/credential-keys', () => ({
    signWithHolderKey: jest.fn(async () => new Uint8Array(64).fill(9)),
    deleteHolderKey: jest.fn(async () => undefined),
    holderKeyAlg: (id: string) => (id.startsWith('privasys.cred-holder.mldsa65.') ? 'ML-DSA-65' : 'ES256'),
}));
jest.mock('../services/biometrics', () => ({ freshBiometric: jest.fn(async () => true) }));
jest.mock('../services/credential-store', () => ({
    listCredentials: jest.fn(),
    readCredential: jest.fn(),
    assignToApp: jest.fn(async () => undefined),
    removeCredential: jest.fn(async () => undefined),
}));

import { createHash } from 'crypto';

import { deleteHolderKey, signWithHolderKey } from '../services/credential-keys';
import { assignToApp, listCredentials, readCredential, removeCredential } from '../services/credential-store';
import {
    buildPresentation,
    findPresentable,
    postPresentation,
    readPresentationRequest,
    sdHash,
    HolderWindow,
} from '../services/oid4vp';
import { freshBiometric } from '../services/biometrics';

const VCT = 'https://vct.privasys.org/verified-attributes/v1';
const NONCE = 'n'.repeat(43);
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const disc = (name: string, value: unknown) => b64(['salt-' + name, name, value]);
const D = { email: disc('email', 'a@b.example'), name: disc('name', 'Ada'), phone: disc('phone_number', '+44'), jti: disc('jti', 'j-1') };

const request = (over: object = {}) => ({
    client_id: 'app-1',
    nonce: NONCE,
    dcql_query: { credentials: [{ id: 'verified-attributes', format: 'dc+sd-jwt', meta: { vct_values: [VCT] }, claims: [{ path: ['email'] }, { path: ['name'] }] }] },
    ...over,
});
const credential = (vct = VCT) => ({
    payload: b64({ vct, exp: 2_000_000_000, cnf: { jwk: {} } }),
    signatures: [
        { protected: b64({ alg: 'ES256' }), header: { disclosures: [D.email, D.name, D.phone, D.jti] }, signature: 'sig-es' },
        { protected: b64({ alg: 'ML-DSA-65' }), signature: 'sig-ml' },
    ],
});
const entry = (id: string, appId: string, storedAt = 1, exp = 2_000_000_000) => ({
    id, appId, source: 's', holderKey: `privasys.cred-holder.${id}`, thumbprint: 't', exp, bound: appId !== '', storedAt,
});
const now = 1_900_000_000;
/** The sign-in's window, opened at `now`. */
async function window(at = now): Promise<HolderWindow> {
    const spy = jest.spyOn(Date, 'now').mockReturnValue(at * 1000);
    try {
        return (await HolderWindow.open('Sign in', 'Cancel'))!;
    } finally {
        spy.mockRestore();
    }
}

beforeEach(() => jest.clearAllMocks());

describe('privasys.id\'s presentation request', () => {
    it('is read in its one shape', () => {
        expect(readPresentationRequest(request())).toEqual({ clientId: 'app-1', nonce: NONCE, vct: [VCT], claims: ['email', 'name'] });
    });

    it.each<[string, object]>([
        ['a short nonce', { nonce: 'n' }],
        ['no client', { client_id: '' }],
        ['two credential queries', { dcql_query: { credentials: [request().dcql_query.credentials[0], request().dcql_query.credentials[0]] } }],
        ['credential sets', { dcql_query: { ...request().dcql_query, credential_sets: [] } }],
        ['another query id', { dcql_query: { credentials: [{ ...request().dcql_query.credentials[0], id: 'x' }] } }],
        ['another format', { dcql_query: { credentials: [{ ...request().dcql_query.credentials[0], format: 'jwt_vc' }] } }],
        ['no vct', { dcql_query: { credentials: [{ ...request().dcql_query.credentials[0], meta: {} }] } }],
        ['a nested claim path', { dcql_query: { credentials: [{ ...request().dcql_query.credentials[0], claims: [{ path: ['address', 'city'] }] }] } }],
        ['no claims', { dcql_query: { credentials: [{ ...request().dcql_query.credentials[0], claims: [] }] } }],
    ])('is refused with %s', (_n, over) => {
        expect(readPresentationRequest(request(over))).toBeNull();
    });
});

describe('the credential presented', () => {
    it('is the app\'s own first, then the pool\'s newest, with an accepted vct and a claim asked for', async () => {
        (listCredentials as jest.Mock).mockResolvedValue([entry('pool-old', '', 1), entry('pool-new', '', 5), entry('mine', 'app-1', 2), entry('other', 'app-2', 9)]);
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential()));
        const req = readPresentationRequest(request())!;
        const p = await findPresentable(req, now);
        expect(p?.entry.id).toBe('mine');
        expect(p?.claims.map((c) => c.name)).toEqual(['email', 'name']);
        (listCredentials as jest.Mock).mockResolvedValue([entry('pool-old', '', 1), entry('pool-new', '', 5), entry('other', 'app-2', 9)]);
        expect((await findPresentable(req, now))?.entry.id).toBe('pool-new');
    });

    it('is none when no credential fits: another vct, expired, or another app\'s', async () => {
        const req = readPresentationRequest(request())!;
        (listCredentials as jest.Mock).mockResolvedValue([entry('x', '', 1)]);
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential('https://other/vct')));
        expect(await findPresentable(req, now)).toBeNull();
        (listCredentials as jest.Mock).mockResolvedValue([entry('x', '', 1, now + 10), entry('y', 'app-2', 1)]);
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential()));
        expect(await findPresentable(req, now)).toBeNull();
    });

    it('holds the value the holder chose, proven, or is not presented', async () => {
        const req = readPresentationRequest(request())!;
        // As the verifier discloses an attribute: {value, method, source}.
        const attr = (value: string, method = 'proven') => ({ value, method, source: 'privasys_mail' });
        const withEmail = (email: unknown) => ({
            ...credential(),
            signatures: [{ ...credential().signatures[0], header: { disclosures: [disc('email', email), disc('name', attr('Ada')), D.jti] } }, credential().signatures[1]],
        });
        const byId: Record<string, unknown> = {
            'newer-other-address': withEmail(attr('z@b.example')),
            'newest-observed-only': withEmail(attr('a@b.example', 'observed')),
            'chosen-address': withEmail(attr('a@b.example')),
        };
        (listCredentials as jest.Mock).mockResolvedValue([entry('newer-other-address', '', 5), entry('newest-observed-only', '', 9), entry('chosen-address', '', 1)]);
        (readCredential as jest.Mock).mockImplementation(async (id: string) => JSON.stringify(byId[id]));
        const p = await findPresentable(req, now, { email: 'A@B.example ' });
        expect(p?.entry.id).toBe('chosen-address');
        // Only the claims chosen: name is asked for and held, but not chosen.
        expect(p?.claims.map((c) => c.name)).toEqual(['email']);
        expect(await findPresentable(req, now, { email: 'nobody@b.example' })).toBeNull();
        expect(await findPresentable(req, now, {})).toBeNull();
    });
});

describe('the presentation', () => {
    const presentable = { entry: entry('mine', 'app-1'), claims: [] };

    it('discloses only the chosen claims asked for, and keeps both issuer signatures unchanged', async () => {
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential()));
        const req = readPresentationRequest(request())!;
        const vp = await buildPresentation(req, presentable, ['email', 'phone_number', 'jti'], await window(), now);
        const [obj] = vp['verified-attributes'];
        expect(obj.payload).toBe(credential().payload);
        expect(obj.signatures[0].protected).toBe(credential().signatures[0].protected);
        expect(obj.signatures[0].signature).toBe('sig-es');
        expect(obj.signatures[0].header!.disclosures).toEqual([D.email]);
        expect(obj.signatures[1]).toEqual({ protected: credential().signatures[1].protected, signature: 'sig-ml' });
        expect(Object.keys(obj.signatures[0].header!).sort()).toEqual(['disclosures', 'kb_jwt']);
    });

    it('binds the KB-JWT to the app, the nonce and exactly what is presented', async () => {
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential()));
        const req = readPresentationRequest(request())!;
        const vp = await buildPresentation(req, presentable, ['name', 'email'], await window(), now);
        const [obj] = vp['verified-attributes'];
        const kb = (obj.signatures[0].header as { kb_jwt: string }).kb_jwt;
        const [h, p] = kb.split('.').slice(0, 2).map((x) => JSON.parse(Buffer.from(x, 'base64url').toString()));
        expect(h).toEqual({ alg: 'ES256', typ: 'kb+jwt' });
        const c = credential();
        const S = `${c.signatures[0].protected}.${c.payload}.sig-es~${D.email}~${D.name}~`;
        const want = createHash('sha256').update(S, 'ascii').digest('base64url');
        expect(p).toEqual({ aud: 'app-1', nonce: NONCE, iat: now, sd_hash: want });
        expect(sdHash(c, [D.email, D.name])).toBe(want);
        expect(signWithHolderKey).toHaveBeenCalledWith('privasys.cred-holder.mine', expect.any(Uint8Array));
    });

    it('is signed with ML-DSA-65 when the holder key is an ML-DSA one', async () => {
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential()));
        const req = readPresentationRequest(request())!;
        const ml = { entry: entry('mldsa65.mine', 'app-1'), claims: [] };
        const vp = await buildPresentation(req, ml, ['email'], await window(), now);
        const kb = (vp['verified-attributes'][0].signatures[0].header as { kb_jwt: string }).kb_jwt;
        expect(JSON.parse(Buffer.from(kb.split('.')[0], 'base64url').toString())).toEqual({ alg: 'ML-DSA-65', typ: 'kb+jwt' });
        expect(signWithHolderKey).toHaveBeenCalledWith('privasys.cred-holder.mldsa65.mine', expect.any(Uint8Array));
    });

    it('is signed only within the sign-in\'s own Face ID, and never with no claim', async () => {
        (readCredential as jest.Mock).mockResolvedValue(JSON.stringify(credential()));
        const req = readPresentationRequest(request())!;
        // A look-alike object is not a window, nor can one be made but by HolderWindow.open.
        await expect(buildPresentation(req, presentable, ['email'], { openedBy: 'sign-in', at: now * 1000 } as never, now)).rejects.toThrow('own Face ID');
        expect(() => new (HolderWindow as unknown as new (a: number, t: symbol) => HolderWindow)(now * 1000, Symbol('holder-window'))).toThrow('only by its sign-in');
        // Older than 30 s.
        await expect(buildPresentation(req, presentable, ['email'], await window(now - 31), now)).rejects.toThrow('own Face ID');
        await expect(buildPresentation(req, presentable, ['phone_number'], await window(), now)).rejects.toThrow('at least one claim');
        expect(signWithHolderKey).not.toHaveBeenCalled();
    });
});

describe('sending it', () => {
    const fetchMock = jest.fn(async () => ({ ok: true, status: 200 }));
    beforeEach(() => {
        fetchMock.mockClear();
        (global as any).fetch = fetchMock;
    });

    it('posts the presentation on the sign-in\'s session, then gives the credential to the app', async () => {
        const vpToken = { 'verified-attributes': [credential()] } as never;
        await postPresentation('tok', 'sess-1', { vpToken, presented: { entry: entry('pool-new', ''), claims: [] }, clientId: 'app-1' });
        const [url, init] = fetchMock.mock.calls[0] as unknown as [string, { headers: Record<string, string>; body: string }];
        expect(url).toBe('https://privasys.id/session/presentation');
        expect(init.headers.Authorization).toBe('Bearer wallet:tok');
        expect(JSON.parse(init.body)).toEqual({ session_id: 'sess-1', vp_token: { 'verified-attributes': [credential()] } });
        expect(assignToApp).toHaveBeenCalledWith('pool-new', 'app-1');
    });

    it('says "none" when nothing fits, and gives nothing to the app', async () => {
        await postPresentation('tok', 'sess-1', { none: true });
        expect(JSON.parse((fetchMock.mock.calls[0] as unknown as [string, { body: string }])[1].body)).toEqual({ session_id: 'sess-1', none: true });
        expect(assignToApp).not.toHaveBeenCalled();
    });

    it('gives nothing to the app when privasys.id refuses', async () => {
        fetchMock.mockResolvedValueOnce({ ok: false, status: 400 });
        await expect(postPresentation('tok', 's', { vpToken: {} as never, presented: { entry: entry('a', ''), claims: [] }, clientId: 'app-1' })).rejects.toThrow('refused');
        expect(assignToApp).not.toHaveBeenCalled();
    });
});

describe('the sign-in\'s window', () => {
    it('is opened by the sign-in\'s own Face ID, asking for the holder keys, and not when declined', async () => {
        expect(await HolderWindow.open('Sign in', 'Cancel')).toBeInstanceOf(HolderWindow);
        expect(freshBiometric).toHaveBeenLastCalledWith('Sign in', 'Cancel', true);
        (freshBiometric as jest.Mock).mockResolvedValueOnce(false);
        expect(await HolderWindow.open('Sign in', 'Cancel')).toBeNull();
    });
});

describe('a new key taking over from an app\'s live one', () => {
    it('names the live one it replaces, only when it is this app\'s, bound and unexpired', async () => {
        const req = readPresentationRequest(request())!;
        const live = { ...entry('mine', 'app-1'), thumbprint: 'tp-old' };
        (listCredentials as jest.Mock).mockResolvedValue([live, entry('pool', '', 3)]);
        // The app's own credential cannot present what is asked now (another vct): the pool's is used.
        (readCredential as jest.Mock).mockImplementation(async (id: string) => JSON.stringify(credential(id === 'mine' ? 'https://old/vct' : VCT)));
        const p = await findPresentable(req, now);
        expect(p?.entry.id).toBe('pool');
        expect(p?.replaces?.id).toBe('mine');
        // Expired, or another app's: nothing is named.
        (listCredentials as jest.Mock).mockResolvedValue([{ ...live, exp: now - 1 }, entry('pool', '', 3), { ...entry('x', 'app-2'), thumbprint: 'tp-x' }]);
        expect((await findPresentable(req, now))?.replaces).toBeUndefined();
    });

    it('sends replaces, and forgets the replaced credential and its key once privasys.id accepts', async () => {
        const fetchMock = jest.fn(async () => ({ ok: true, status: 200 }));
        (global as any).fetch = fetchMock;
        const old = { ...entry('mine', 'app-1'), thumbprint: 'tp-old' };
        await postPresentation('tok', 's1', { vpToken: {} as never, presented: { entry: entry('pool', ''), claims: [], replaces: old }, clientId: 'app-1' });
        expect(JSON.parse((fetchMock.mock.calls[0] as unknown as [string, { body: string }])[1].body).replaces).toBe('tp-old');
        expect(removeCredential).toHaveBeenCalledWith('mine');
        expect(deleteHolderKey).toHaveBeenCalledWith('privasys.cred-holder.mine');
    });
});
