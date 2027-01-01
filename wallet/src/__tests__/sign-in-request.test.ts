// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A request is what privasys.id says it is. What a code, a notification or a
 * relay says counts only where privasys.id leaves it to them.
 */

const mockDescriptor = jest.fn();
jest.mock('@/services/descriptor', () => ({ fetchDescriptor: (...a: unknown[]) => mockDescriptor(...a) }));
const mockApproval = jest.fn();
jest.mock('@/services/attribute-approval-api', () => ({ fetchAttributeApproval: (a: string) => mockApproval(a) }));

import type { QRPayload } from '@/services/sign-in-payload';
import { askedFrom, deviceBinding, resolveSignIn, siteHost, spendAsk, voucherCardNeeded } from '@/services/sign-in-request';

const RELAY = 'wss://relay.privasys.org/relay';
const stated = (over: object = {}) => ({
    session_id: 's1',
    client_id: 'real-client',
    client_name: 'Real Service',
    page: 'https://real.example',
    user_agent: 'UA',
    ip: '192.0.2.1',
    relays: [RELAY],
    requested_attributes: ['email'],
    attribute_requirements: { email: { essential: true, assurance: 'any' } },
    disclosure_vouchers: [],
    privacy_policy_url: 'https://real.example/privacy',
    ...over,
});
const claims = (over: object = {}): QRPayload =>
    ({
        origin: 'privasys.id',
        rpId: 'privasys.id',
        sessionId: 's1',
        brokerUrl: RELAY,
        clientId: 'other-client',
        appName: 'Trusted Bank',
        privacyPolicyUrl: 'https://evil.example',
        requestedBy: 'agent',
        requestedAttributes: ['email', 'phone_number'],
        facts: { page: 'https://bank.example', userAgent: 'x', address: 'y' },
        ...over,
    }) as QRPayload;

const answer = (status: number, body: unknown = {}) => {
    globalThis.fetch = jest.fn(async () => ({ status, ok: status === 200, json: async () => body })) as never;
};
const refused = (reason: string) => expect.objectContaining({ name: 'RequestRefused', reason });

beforeEach(() => jest.clearAllMocks());

describe('verifier credentials to present', () => {
    const pr = {
        client_id: 'real-client',
        nonce: 'n'.repeat(43),
        dcql_query: { credentials: [{ id: 'verified-attributes', format: 'dc+sd-jwt', meta: { vct_values: ['v'] }, claims: [{ path: ['email'] }] }] },
    };

    it('are read from privasys.id\'s statement', async () => {
        answer(200, stated({ presentation_request: pr }));
        expect((await resolveSignIn(claims())).presentationRequest).toEqual({ clientId: 'real-client', nonce: 'n'.repeat(43), vct: ['v'], claims: ['email'] });
    });

    it('are never taken from the request\'s own claim', async () => {
        answer(200, stated());
        const r = await resolveSignIn(claims({ presentationRequest: { clientId: 'evil', nonce: 'x', vct: ['v'], claims: ['email'] }, presentation_request: pr } as object));
        expect(r.presentationRequest).toBeUndefined();
    });

    it('are none when the statement\'s shape is not the one this wallet presents', async () => {
        answer(200, stated({ presentation_request: { ...pr, nonce: 'short' } }));
        expect((await resolveSignIn(claims())).presentationRequest).toBeUndefined();
    });
});

describe('a device sign-in', () => {
    it('is one when privasys.id says so, or when the client is the Privasys CLI', async () => {
        answer(200, stated({ device: true, agent_name: '' }));
        expect((await resolveSignIn(claims())).device).toBe(true);
        answer(200, stated({ client_id: 'privasys-cli', client_name: 'Privasys CLI' }));
        expect((await resolveSignIn(claims())).device).toBe(true);
        answer(200, stated());
        expect((await resolveSignIn(claims())).device).toBeUndefined();
    });

    it('is never one because the request claims it', async () => {
        answer(200, stated());
        expect((await resolveSignIn(claims({ device: true }))).device).toBeUndefined();
    });
});

describe('a device sign-in\'s card', () => {
    const facts = (over: object = {}) =>
        stated({
            client_id: 'privasys-cli',
            client_name: 'Privasys CLI',
            device: true,
            user_code: 'B33D-PGJL',
            platform: 'privasys-platform-test',
            started_from: { ip: '203.0.113.7' },
            access: 'platform-account-api',
            ...over,
        });

    it('binds what the card shows, as privasys.id\'s vector', () => {
        expect(deviceBinding('Privasys CLI', 'B33D-PGJL', 'privasys-platform-test', '203.0.113.7', 'platform-account-api'))
            .toBe('vYoizF3saikq--Ta4lO3X9CwfnJLvfAM22tk0l53spI');
    });

    it('is read from privasys.id\'s statement, with the service name it states', async () => {
        answer(200, facts());
        const r = await resolveSignIn(claims({ appName: 'Something Else' }));
        expect(r.device).toBe(true);
        expect(r.deviceCard).toEqual({
            userCode: 'B33D-PGJL',
            platform: 'privasys-platform-test',
            startedFrom: '203.0.113.7',
            access: 'platform-account-api',
            binding: 'vYoizF3saikq--Ta4lO3X9CwfnJLvfAM22tk0l53spI',
        });
    });

    it('is absent when privasys.id states no device facts yet, and the sign-in still counts as a device\'s', async () => {
        answer(200, stated({ client_id: 'privasys-cli', client_name: 'Privasys CLI', device: true }));
        const r = await resolveSignIn(claims());
        expect(r.device).toBe(true);
        expect(r.deviceCard).toBeUndefined();
    });

    it('is refused when it would also open a sealed session, whichever side says so', async () => {
        answer(200, facts({ sealed: { apps: ['app.apps.privasys.org'] } }));
        await expect(resolveSignIn(claims())).rejects.toEqual(refused('untrusted'));
        answer(200, facts());
        await expect(resolveSignIn(claims({ mode: 'session-relay', appHost: 'app.apps.privasys.org', sdkPub: 'x', nonce: 'n' })))
            .rejects.toEqual(refused('untrusted'));
        // privasys.id's own form of a device request: a sealed part naming no app.
        answer(200, facts({ sealed: { apps: [] } }));
        await expect(resolveSignIn(claims())).resolves.toMatchObject({ device: true });
    });

    it.each<[string, object, string]>([
        ['a code that is not plain', { user_code: 'b33d pgjl' }, 'untrusted'],
        ['a code with a newline', { user_code: 'B33D\nPGJL' }, 'untrusted'],
        ['a platform that is not plain', { platform: 'privasys platform' }, 'untrusted'],
        ['no address it started from', { started_from: {} }, 'untrusted'],
        ['an address that is not one', { started_from: { ip: 'evil.example' } }, 'untrusted'],
        ['a service name with a newline', { client_name: 'Privasys\nCLI' }, 'untrusted'],
        ['an access this wallet does not know', { access: 'everything' }, 'update'],
    ])('is refused for %s', async (_n, over, reason) => {
        answer(200, facts(over));
        await expect(resolveSignIn(claims())).rejects.toEqual(refused(reason));
    });
});

describe('a sign-in at privasys.id', () => {
    it('is what privasys.id states, whatever it claims', async () => {
        answer(200, stated());
        const r = await resolveSignIn(claims());
        expect(globalThis.fetch).toHaveBeenCalledWith('https://privasys.id/session/request?session_id=s1', expect.anything());
        expect(r).toMatchObject({
            origin: 'privasys.id',
            rpId: 'privasys.id',
            clientId: 'real-client',
            appName: 'Real Service',
            facts: { page: 'https://real.example', userAgent: 'UA', address: '192.0.2.1' },
            requestedAttributes: ['email'],
            privacyPolicyUrl: 'https://real.example/privacy',
        });
        expect(r.requestedBy).toBeUndefined();
    });

    it('is asked for at privasys.id and never at the origin it names', async () => {
        answer(200, stated());
        const r = await resolveSignIn(claims({ origin: 'evil.example', rpId: 'evil.example' }));
        expect((globalThis.fetch as jest.Mock).mock.calls[0][0]).toMatch(/^https:\/\/privasys\.id\//);
        expect(r).toMatchObject({ origin: 'privasys.id', rpId: 'privasys.id' });
    });

    it.each([
        { origin: 'privasys.id' },
        { rpId: 'privasys.id' },
        { origin: 'https://PRIVASYS.id/', rpId: 'app.example' },
        { origin: undefined, rpId: 'app.example' },
    ])('is refused when privasys.id does not know it: %j', async (over) => {
        answer(404);
        const p = claims({ origin: 'app.example', rpId: 'app.example', ...over });
        await expect(resolveSignIn(p)).rejects.toEqual(refused('over'));
    });

    it('is not opened on the claims alone when there is no answer', async () => {
        answer(429);
        await expect(resolveSignIn(claims())).rejects.toEqual(refused('unavailable'));
        globalThis.fetch = jest.fn(async () => Promise.reject(new Error('offline'))) as never;
        await expect(resolveSignIn(claims())).rejects.toEqual(refused('unavailable'));
        answer(200, stated({ session_id: 'other' }));
        await expect(resolveSignIn(claims())).rejects.toEqual(refused('unavailable'));
    });

    it('names no page when the page is empty or not plain ASCII', async () => {
        answer(200, stated({ page: '' }));
        expect((await resolveSignIn(claims())).facts?.page).toBe('');
        answer(200, stated({ page: 'https://reаl.example' }));
        expect((await resolveSignIn(claims())).facts?.page).toBe('');
    });

    it('names the agent of a device sign-in, from privasys.id', async () => {
        answer(200, stated({ device: true, agent_name: 'CLI', page: '', sealed: { apps: [] } }));
        expect((await resolveSignIn(claims())).requestedBy).toBe('CLI');
    });
});

describe('the sealed part', () => {
    const claimed = { mode: 'session-relay', appHost: 'evil.example', extraAppHosts: ['b.example'], sdkPub: 'their-key', nonce: 'n', spend: { cap: 9 } };

    it('comes from privasys.id, the first app being the main one', async () => {
        answer(200, stated({ sealed: { apps: ['a.example', 'c.example'], sdk_pub: 'key', spend: { cap: 5 } } }));
        const r = await resolveSignIn(claims(claimed));
        expect(r).toMatchObject({ mode: 'session-relay', appHost: 'a.example', extraAppHosts: ['c.example'], sdkPub: 'key', spend: { cap: 5 } });
        expect(r.nonce).toBeUndefined();
    });

    it('is nothing when the page approves no app', async () => {
        answer(200, stated({ sealed: { apps: [] } }));
        const r = await resolveSignIn(claims(claimed));
        expect([r.mode, r.appHost, r.extraAppHosts, r.sdkPub, r.spend]).toEqual([undefined, undefined, undefined, undefined, undefined]);
    });

    it('comes from the details while the frame does not tell privasys.id', async () => {
        answer(200, stated());
        expect(await resolveSignIn(claims(claimed))).toMatchObject(claimed);
    });
});

describe('the relay', () => {
    const short = (relayHost: string) => ({ sessionId: 's1', descriptor: { relayHost, hash: 'h' } }) as QRPayload;

    it('is not contacted when it is not a registered one', async () => {
        answer(200, stated());
        await expect(resolveSignIn(short('evil.example'))).rejects.toEqual(refused('relay'));
        expect(mockDescriptor).not.toHaveBeenCalled();
    });

    it('is refused when the details name another', async () => {
        answer(200, stated());
        await expect(resolveSignIn(claims({ brokerUrl: 'wss://evil.example/relay' }))).rejects.toEqual(refused('relay'));
        mockDescriptor.mockResolvedValue(claims({ brokerUrl: 'wss://evil.example/relay' }));
        await expect(resolveSignIn(short('relay.privasys.org'))).rejects.toEqual(refused('relay'));
    });

    it('gives the details a short code points to, for the same session only', async () => {
        answer(200, stated());
        mockDescriptor.mockResolvedValue(claims({ mode: 'session-relay', appHost: 'a.example', sdkPub: 'k' }));
        expect(await resolveSignIn(short('relay.privasys.org'))).toMatchObject({ appHost: 'a.example', brokerUrl: RELAY });
        mockDescriptor.mockResolvedValue(claims({ sessionId: 's2' }));
        await expect(resolveSignIn(short('relay.privasys.org'))).rejects.toEqual(refused('untrusted'));
    });

    it('is not needed for the details once privasys.id has them all', async () => {
        answer(200, stated({ sealed: { apps: [] } }));
        expect(await resolveSignIn(short('relay.privasys.org'))).toMatchObject({ brokerUrl: RELAY, clientId: 'real-client' });
        expect(mockDescriptor).not.toHaveBeenCalled();
    });

    it('may fail for a notification, which goes on without it, but not for a code', async () => {
        answer(200, stated());
        mockDescriptor.mockRejectedValue(new Error('descriptor fetch failed: HTTP 500'));
        const descriptor = { relayHost: 'relay.privasys.org', hash: 'h' };
        expect(await resolveSignIn(claims({ descriptor }))).toMatchObject({ clientId: 'real-client' });
        await expect(resolveSignIn(short('relay.privasys.org'))).rejects.toEqual(refused('failed'));
        mockDescriptor.mockRejectedValue(new Error('descriptor hash mismatch'));
        await expect(resolveSignIn(claims({ descriptor }))).rejects.toEqual(refused('untrusted'));
    });
});

it('an app with its own passkeys stays, with nothing it says about who asks', async () => {
    answer(404);
    const r = await resolveSignIn(claims({ origin: 'app.example', rpId: 'app.example', mode: 'session-relay', appHost: 'app.example', sdkPub: 'k' }));
    expect(r).toMatchObject({ rpId: 'app.example', origin: 'app.example', mode: 'session-relay', appHost: 'app.example' });
    expect([r.appName, r.clientId, r.requestedBy, r.privacyPolicyUrl, r.facts]).toEqual([undefined, undefined, undefined, undefined, undefined]);
});

describe('an app with its own passkeys is one site', () => {
    const own = (over: object = {}) => claims({ origin: 'app.example', rpId: 'app.example', ...over });
    const sealed = { mode: 'session-relay', sdkPub: 'k' };
    beforeEach(() => answer(404));

    it.each([
        ['its own host', {}],
        ['its own host on another port', { origin: 'https://App.example:8443' }],
        ['the app it approves, on another port', { ...sealed, appHost: 'app.example:8443' }],
        ['an enclave app', { ...sealed, origin: 'a.apps.privasys.org:443', rpId: 'a.apps.privasys.org', appHost: 'a.apps.privasys.org' }],
    ])('%s is opened', async (_n, over) => {
        await expect(resolveSignIn(own(over))).resolves.toMatchObject({ brokerUrl: RELAY });
    });

    it.each([
        ['another host', { origin: 'other.example' }],
        ['a host under it', { origin: 'https://login.app.example' }],
        ['an app to approve under it', { ...sealed, appHost: 'api.app.example' }],
        ['a host that ends the same', { origin: 'myapp.example' }],
        ['the host above', { origin: 'app.example', rpId: 'login.app.example' }],
        ['an app to approve elsewhere', { ...sealed, appHost: 'other.example' }],
        ['no app to approve', { ...sealed, appHost: undefined }],
        ['another enclave app', { origin: 'b.apps.privasys.org', rpId: 'a.apps.privasys.org' }],
        ['the name enclave apps share', { origin: 'a.apps.privasys.org', rpId: 'apps.privasys.org' }],
        ['the name above that', { origin: 'a.apps.test.privasys.org', rpId: 'privasys.org' }],
        ['no rpId', { rpId: '' }],
    ])('%s is refused', async (_n, over) => {
        await expect(resolveSignIn(own(over))).rejects.toMatchObject({ name: 'RequestRefused' });
    });

    it.each(['ws://relay.privasys.org/relay', 'https://relay.privasys.org/relay', 'wss://u:p@relay.example/relay', 'wss://relay.example/relay?x=1', 'wss://relay.example/#x', 'wss://', '', undefined])(
        'the relay %p is refused', async (brokerUrl) => {
            await expect(resolveSignIn(own({ brokerUrl }))).rejects.toEqual(refused('untrusted'));
        });

    it('approves one app', async () => {
        const r = await resolveSignIn(own({ ...sealed, appHost: 'app.example', extraAppHosts: ['b.example'] }));
        expect(r.appHost).toBe('app.example');
        expect(r).not.toHaveProperty('extraAppHosts');
    });

    it('is given no details of the holder, whatever it asks for', async () => {
        const r = await resolveSignIn(own({
            requestedAttributes: ['email', 'holder_present'],
            attributeRequirements: { email: { essential: true, assurance: 'any' } },
            disclosureVouchers: [{ token: 'h.e.s', claims: ['age_over_18'] }],
            presentationRequest: { anything: true },
        }));
        expect(Object.keys(r).sort()).toEqual(['brokerUrl', 'origin', 'ownPasskeys', 'rpId', 'sessionId']);
    });
});

it('a request privasys.id knows is never one with an app\'s own passkeys, whatever it claims', async () => {
    answer(200, stated());
    expect(await resolveSignIn(claims({ ownPasskeys: true }))).not.toHaveProperty('ownPasskeys');
});

describe('a host that is not written plainly', () => {
    const own = { origin: 'app.example', rpId: 'app.example', mode: 'session-relay', appHost: 'app.example', sdkPub: 'k' };
    const odd = ['privasys%2eid', 'privasys．id', 'privasys。id', 'privаsys.id', 'ｐrivasys.id', 'privasys.id\\.app.example', 'a b.example', 'a_b.example', ''];

    it.each(odd)('"%s" is refused in a request of an app itself, wherever it is', async (h) => {
        answer(404);
        for (const over of [{ origin: h }, { origin: `https://${h}` }, { rpId: h }, { appHost: h }]) {
            await expect(resolveSignIn(claims({ ...own, ...over }))).rejects.toMatchObject({ name: 'RequestRefused' });
        }
    });

    it.each(odd)('"%s" is refused as an app to approve', async (h) => {
        answer(200, stated());
        await expect(resolveSignIn(claims({ ...own, appHost: h }))).rejects.toEqual(refused('untrusted'));
        await expect(resolveSignIn({ mode: 'voucher-only', sid: 's', rpId: 'privasys.id', appHost: h } as unknown as QRPayload)).rejects.toEqual(refused('untrusted'));
    });

    it('is not a port, capitals or the scheme of an origin', async () => {
        answer(404);
        const r = await resolveSignIn(claims({ ...own, origin: 'https://App.example:8443' }));
        expect(r.origin).toBe('https://App.example:8443');
    });
});

describe('a request for more details', () => {
    const p = { mode: 'attribute-step-up', approval: 'cap', approvalOptions: { publicKey: { challenge: 'theirs' } }, addedAttributes: ['x'] } as unknown as QRPayload;

    it('is read from privasys.id, options and all', async () => {
        answer(200, stated());
        mockApproval.mockResolvedValue({ approval: 'cap', session_id: 's1', added: ['email', 'phone_number'], options: { publicKey: { challenge: 'ours' } } });
        const r = await resolveSignIn(p);
        expect(r).toMatchObject({ mode: 'attribute-step-up', approval: 'cap', clientId: 'real-client', approvalOptions: { publicKey: { challenge: 'ours' } } });
        // Only what the request asks for at privasys.id.
        expect(r.addedAttributes).toEqual(['email']);
    });

    it('is over when either answer is missing', async () => {
        mockApproval.mockResolvedValue(null);
        await expect(resolveSignIn(p)).rejects.toEqual(refused('over'));
        answer(404);
        mockApproval.mockResolvedValue({ approval: 'cap', session_id: 's1', added: [], options: {} });
        await expect(resolveSignIn(p)).rejects.toEqual(refused('over'));
    });
});

describe('one more app for a live session', () => {
    const p = { mode: 'voucher-only', sid: 'sid', rpId: 'privasys.id', origin: 'evil.example', appHost: 'a.example', sdkPub: 'k', clientId: 'c', appName: 'Bank' } as unknown as QRPayload;

    it('is at privasys.id, and shows no name', async () => {
        const r = await resolveSignIn(p);
        expect(r).toMatchObject({ origin: 'privasys.id', rpId: 'privasys.id', sid: 'sid', appHost: 'a.example' });
        expect(r.appName).toBeUndefined();
    });

    it('is refused anywhere else', async () => {
        await expect(resolveSignIn({ ...p, rpId: 'app.example' })).rejects.toEqual(refused('untrusted'));
    });

    it('keeps the host of the page that asked, and the spending it asks for', async () => {
        const r = await resolveSignIn({ ...p, site: 'https://Developer.Privasys.org', spend: '{"cap":"5000000"}' } as unknown as QRPayload);
        expect(r.site).toBe('developer.privasys.org');
        expect(r.spend).toEqual({ cap: 5000000 });
        expect(askedFrom(r)).toBe('developer.privasys.org');
        expect(voucherCardNeeded(r)).toBe(true);
    });

    it('says nothing of a page on the app itself, and shows no card for it', async () => {
        const r = await resolveSignIn({ ...p, site: 'https://a.example' } as unknown as QRPayload);
        expect(askedFrom(r)).toBeUndefined();
        expect(voucherCardNeeded(r)).toBe(false);
        expect(r.spend).toBeUndefined();
    });
});

describe('what a voucher-only push says of itself', () => {
    it('names a page only as an https origin', () => {
        expect(siteHost('https://developer.privasys.org/')).toBe('developer.privasys.org');
        expect(siteHost('https://localhost:5173')).toBe('localhost:5173');
        for (const v of ['http://a.example', 'https://a.example/path', 'https://u@a.example', 'https://a b', 'a.example', 7, undefined]) {
            expect(siteHost(v)).toBeUndefined();
        }
    });

    it('asks to spend with a whole cap, or the default', () => {
        expect(spendAsk({ cap: 7 })).toEqual({ cap: 7 });
        expect(spendAsk('{}')).toEqual({});
        expect(spendAsk({ cap: -1 })).toEqual({});
        expect(spendAsk({ cap: 1.5 })).toEqual({});
        expect(spendAsk({ cap: '1e9' })).toEqual({});
        for (const v of [undefined, null, 'not json', '[1]', 3]) expect(spendAsk(v)).toBeUndefined();
    });

    it('is shown only on a voucher-only request', () => {
        const q = { mode: 'session-relay', appHost: 'a.example', site: 'b.example', spend: {} } as unknown as QRPayload;
        expect(askedFrom(q)).toBeUndefined();
        expect(voucherCardNeeded(q)).toBe(false);
    });
});

describe("A usage dashboard sign-in's card", () => {
    const APP = '304e0fe6-2f80-473a-a8c7-68916de8db65';
    const insights = (over: object = {}, i: object = {}) =>
        stated({
            client_id: 'privasys-insights',
            client_name: 'Privasys Insights',
            page: 'https://insights.privasys.org',
            requested_attributes: [],
            attribute_requirements: {},
            insights: { app_id: APP, app_name: 'Privasys Drive', return_host: 'insights.privasys.org', ...i },
            ...over,
        });

    it("is read from privasys.id's statement, never the code's claim", async () => {
        answer(200, insights());
        const r = await resolveSignIn(claims({ appName: 'Trusted Bank', insightsCard: { appId: 'x', appName: 'Evil', returnHost: 'evil.example' } } as object));
        expect(r.insightsCard).toEqual({ appId: APP, appName: 'Privasys Drive', returnHost: 'insights.privasys.org' });
    });

    it('is absent for any other client', async () => {
        answer(200, stated());
        expect((await resolveSignIn(claims())).insightsCard).toBeUndefined();
    });

    it.each([
        ['the insights client without its app', insights({ insights: undefined })],
        ['an app for another client', stated({ insights: { app_id: APP, app_name: 'A', return_host: 'h.example' } })],
        ['an app id that is not one', insights({}, { app_id: 'drive' })],
        ['no app name', insights({}, { app_name: '' })],
        ['a return host that is not plain', insights({ page: 'https://insights.privasys.org' }, { return_host: 'insights.privasys.org/x' })],
        ['a page that is not the return host', insights({ page: 'https://other.example' })],
        ['data asked for', insights({ requested_attributes: ['email'] })],
        ['a sealed session', insights({ sealed: { apps: ['app.apps.privasys.org'] } })],
        ['credentials to present', insights({ presentation_request: {} })],
        ['a device sign-in too', insights({ device: true })],
    ])('is refused with %s', async (_name, body) => {
        answer(200, body);
        await expect(resolveSignIn(claims())).rejects.toEqual(refused('untrusted'));
    });
});

describe("A site with no registered client's card", () => {
    const origin = (over: object = {}, site: object = {}, id = 'origin:https://shop.example.co.uk') =>
        stated({
            client_id: id,
            client_name: 'shop.example.co.uk',
            page: 'https://shop.example.co.uk/login',
            requested_attributes: ['email'],
            origin_site: { domain: 'example.co.uk', host: 'shop.example.co.uk', development: false, ...site },
            ...over,
        });

    it("is read from privasys.id's statement and named by its domain, never by a name the page chose", async () => {
        answer(200, origin({ client_name: 'Trusted Bank' }));
        const r = await resolveSignIn(claims({ appName: 'Trusted Bank', originSite: { domain: 'bank.example', host: 'bank.example', development: false } } as object));
        expect(r.originSite).toEqual({ domain: 'example.co.uk', host: 'shop.example.co.uk', development: false });
        expect(r.appName).toBe('example.co.uk');
    });

    it('keeps punycode as it is', async () => {
        answer(200, origin({}, { domain: 'xn--pple-43d.com', host: 'xn--pple-43d.com' }, 'origin:https://xn--pple-43d.com'));
        expect((await resolveSignIn(claims())).originSite).toEqual({ domain: 'xn--pple-43d.com', host: 'xn--pple-43d.com', development: false });
    });

    it('is a development site on this computer, port included', async () => {
        answer(200, origin({}, { domain: 'localhost', host: 'localhost:5173', development: true }, 'origin:http://localhost:5173'));
        expect((await resolveSignIn(claims())).originSite).toEqual({ domain: 'localhost', host: 'localhost:5173', development: true });
        answer(200, origin({}, { domain: '127.0.0.1', host: '127.0.0.1:8080', development: true }, 'origin:https://127.0.0.1:8080'));
        expect((await resolveSignIn(claims())).originSite?.development).toBe(true);
    });

    it('is absent for a registered client', async () => {
        answer(200, stated());
        expect((await resolveSignIn(claims())).originSite).toBeUndefined();
    });

    it.each([
        ['an origin client without its site', origin({ origin_site: undefined })],
        ['a site for a registered client', stated({ origin_site: { domain: 'real.example', host: 'real.example', development: false } })],
        ['a host that is not the origin', origin({}, { host: 'evil.example' })],
        ['a port the origin does not have', origin({}, { host: 'shop.example.co.uk:8443' })],
        ['a domain that is not the end of the host', origin({}, { domain: 'other.co.uk' })],
        ['a domain that only ends like it', origin({}, { domain: 'ple.co.uk' })],
        ['a domain in another script', origin({}, { domain: 'еxample.co.uk' })],
        ['a domain in capitals', origin({}, { domain: 'Example.co.uk' })],
        ['a site said to be on this computer that is not', origin({}, { development: true })],
        ['this computer not said to be', origin({}, { domain: 'localhost', host: 'localhost:3000', development: false }, 'origin:http://localhost:3000')],
        ['plain http off this computer', origin({}, {}, 'origin:http://shop.example.co.uk')],
        ['an origin with a path', origin({}, {}, 'origin:https://shop.example.co.uk/x')],
        ['an origin in capitals', origin({}, {}, 'origin:https://Shop.example.co.uk')],
        ['a development flag that is not a boolean', origin({}, { development: 'false' })],
    ])('is refused with %s', async (_name, body) => {
        answer(200, body);
        await expect(resolveSignIn(claims())).rejects.toEqual(refused('untrusted'));
    });
});

describe('The connect route', () => {
    it('always shows the card of a usage dashboard sign-in, as a device one', () => {
        const src = require('fs').readFileSync(require('path').join(__dirname, '../routes/connect.tsx'), 'utf8') as string;
        expect(src).toMatch(/device: payload\.device === true \|\| !!payload\.insightsCard,/);
    });

    it("always shows a screen for a sign-in with an app's own passkeys", () => {
        const src = require('fs').readFileSync(require('path').join(__dirname, '../routes/connect.tsx'), 'utf8') as string;
        expect(src).toMatch(/ownPasskeys: payload\.ownPasskeys === true,/);
        // Both screens it can show carry the note.
        const step = require('fs').readFileSync(require('path').join(__dirname, '../components/connect/SignInStep.tsx'), 'utf8') as string;
        for (const s of [src, step]) expect(s).toMatch(/<OwnPasskeysNote qr=\{qr\} \/>/);
    });
});
