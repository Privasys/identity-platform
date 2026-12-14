// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What the wallet does with each answer the resource service can give when it
 * is asked to mint a capability.
 *
 * Three of them are ordinary outcomes rather than failures, and telling them
 * apart is the whole point: a question is not a refusal, a provider saying no
 * is not the service failing, and only the last of these may ever tell the
 * holder that access was not granted.
 */

jest.mock('../../modules/native-ratls/src/index', () => ({ makeRaTlsFetch: jest.fn() }));
// The attestation service reaches for native modules on import; a mint only
// asks it to make sure an attestation is in place.
jest.mock('@/services/wia', () => ({ ensureWia: jest.fn(async () => null) }));
jest.mock('@/services/platform-token', () => ({
    attestedDrive: jest.fn(async () => null),
    callWithHostKey: jest.fn(async (_host: string, call: (t: string) => Promise<Response>) => ({ res: await call('tok'), token: 'tok' })),
}));
// The instance proof signs with the biometric-gated device key; here it is a
// recognisable stand-in so a test can see where it was, and was not, attached.
// Drive's service loads its SDK on import; here Drive is at drive.apps.privasys.org.
jest.mock('@/services/drive', () => ({
    isDriveHost: jest.fn(async (host: string) => host === 'drive.apps.privasys.org'),
    attestDrive: jest.fn(async () => undefined),
}));
jest.mock('@/services/wallet-call', () => ({
    walletCallHeaders: jest.fn(async (method: string, path: string) => ({
        'X-Privasys-Wallet-Proof': `proof:${method}:${path}`,
    })),
}));

import { makeRaTlsFetch } from '../../modules/native-ratls/src/index';
import { ensureWia } from '@/services/wia';
import {
    createCapability,
    isProviderRefusal,
    isStaleTenantKey,
    parsePendingCapability,
    CapabilityError,
} from '@/services/capabilities';

const raTls = makeRaTlsFetch as unknown as jest.Mock;

const pending = () =>
    parsePendingCapability({
        nonce: 'a'.repeat(64),
        binding_pubkey: 'YmluZGluZy1rZXk=',
        resource_app: 'privasys-mail-connector',
        capability: {
            kind: 'mail.mailbox',
            permissions: ['read', 'write'],
            resource_label: 'me@example.org',
            request: { mailbox: 'me@example.org' },
        },
    });

/** The last body posted to the resource service, parsed. */
let posted: Record<string, unknown> = {};

function answer(status: number, body: unknown) {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    raTls.mockReturnValue(async (_url: string, init?: { body?: string }) => {
        posted = JSON.parse(init?.body ?? '{}');
        return {
            ok: status >= 200 && status < 300,
            status,
            json: async () => JSON.parse(text),
            text: async () => text,
        };
    });
}

const mint = (setup?: Record<string, unknown>) =>
    createCapability({
        resourceHost: 'connector.apps.privasys.org',
        subjectAppId: '3f6d1a0e-0000-4000-8000-000000000001',
        pending: pending(),
        expiresUnix: 1_900_000_000,
        setup,
    });

beforeEach(() => {
    posted = {};
    raTls.mockReset();
});

describe('200', () => {
    it('grants, and carries the answers to the service and nowhere else', async () => {
        answer(200, { capability_id: 'cap-1', service_result: { mailbox_id: 'm1' } });
        const out = await mint({ user: 'me@example.org', password: 'pw' });

        expect(out.status).toBe('granted');
        if (out.status !== 'granted') return;
        expect(out.granted.capability_id).toBe('cap-1');
        expect(out.granted.service_result).toEqual({ mailbox_id: 'm1' });
        expect(posted.setup).toEqual({ user: 'me@example.org', password: 'pw' });
        // What was displayed, so the minted capability cannot be wider than
        // the one approved.
        expect(posted.permissions).toEqual(['read', 'write']);
    });

    it('sends no setup field at all when there was nothing to answer', async () => {
        answer(200, { capability_id: 'cap-2' });
        await mint(undefined);
        expect('setup' in posted).toBe(false);
    });
});

// The attestation lasts 48 hours, so a holder two days from their last sign-in
// used to mint at a service with no proof and be refused. A mint at a service
// that asks for the proof now renews it first.
describe('the instance attestation', () => {
    const ensure = ensureWia as unknown as jest.Mock;
    const atService = (serviceUrl?: string) =>
        createCapability({
            resourceHost: 'connector.apps.privasys.org',
            subjectAppId: '3f6d1a0e-0000-4000-8000-000000000001',
            pending: { ...pending(), service_url: serviceUrl },
            expiresUnix: 1_900_000_000,
        });

    it('is renewed before a mint at a service that asks for the proof', async () => {
        ensure.mockClear();
        answer(200, { capability_id: 'cap-3' });
        await atService('https://connector.apps.privasys.org/v1/capabilities');
        expect(ensure).toHaveBeenCalledTimes(1);
    });

    it('does not stop the mint when it cannot be renewed', async () => {
        ensure.mockClear();
        ensure.mockRejectedValueOnce(new Error('offline'));
        answer(200, { capability_id: 'cap-4' });
        const out = await atService('https://connector.apps.privasys.org/v1/capabilities');
        expect(ensure).toHaveBeenCalledTimes(1);
        expect(out.status).toBe('granted');
    });

    it('is left alone where no proof is sent, so no prompt appears for nothing', async () => {
        ensure.mockClear();
        answer(200, { capability_id: 'cap-5' });
        await atService(undefined);
        expect(ensure).not.toHaveBeenCalled();
    });
});

describe('428', () => {
    // A question, not a failure. It must not reach the path that tells the
    // holder access was not granted, because nothing has been refused.
    it('comes back as one more step rather than an error', async () => {
        answer(428, {
            elicit: {
                message: 'We could not find your mail server.',
                requestedSchema: {
                    type: 'object',
                    properties: { imap_host: { type: 'string', title: 'IMAP server' } },
                    required: ['imap_host'],
                },
            },
        });
        const out = await mint({ user: 'me@example.org', password: 'pw' });

        expect(out.status).toBe('incomplete');
        if (out.status !== 'incomplete') return;
        expect(out.requirement.message).toBe('We could not find your mail server.');
        expect(out.requirement.fields.map((f) => f.name)).toEqual(['imap_host']);
    });

    it('is an error when the service does not say what it wants', async () => {
        answer(428, { elicit: { message: 'more please' } });
        await expect(mint({})).rejects.toThrow(CapabilityError);
    });
});

describe('502', () => {
    // The provider behind the service said no. The holder edits the form and
    // tries again; nothing was granted and nothing was sealed.
    it('carries the service sentence, which is the only account of why', async () => {
        answer(502, { error: 'the mailbox refused these details: invalid credentials' });
        const e = await mint({ user: 'me@example.org', password: 'wrong' }).catch((x) => x);

        expect(isProviderRefusal(e)).toBe(true);
        expect(e.message).toBe('the mailbox refused these details: invalid credentials');
    });

    it('carries no sentence at all rather than a page of HTML', async () => {
        answer(502, '<html>Bad Gateway</html>');
        const e = await mint({}).catch((x) => x);
        expect(isProviderRefusal(e)).toBe(true);
        expect(e.message).toBe('');
    });
});

describe('everything else', () => {
    it('is a failure, with the status the holder can report', async () => {
        answer(403, { error: 'nope' });
        const e = await mint({}).catch((x) => x);
        expect(isProviderRefusal(e)).toBe(false);
        expect(e).toBeInstanceOf(CapabilityError);
        expect(e.status).toBe(403);
    });

    // Still recognised as the one failure the wallet can fix in place, rather
    // than being swallowed by the new outcomes above it.
    it('still recognises a stale vault key', async () => {
        answer(409, { code: 'vault_key_stale' });
        const e = await mint({}).catch((x) => x);
        expect(isStaleTenantKey(e)).toBe(true);
    });
});

describe('the setup a request declares', () => {
    // Minting without a form the wallet could not draw would send the service
    // an answer nobody gave.
    it('refuses the whole request when the wallet cannot draw it', () => {
        expect(() =>
            parsePendingCapability({
                nonce: 'a'.repeat(64),
                binding_pubkey: 'k',
                resource_app: 'svc',
                capability: {
                    kind: 'mail.mailbox',
                    permissions: ['read'],
                    resource_label: 'me@example.org',
                    request: {},
                },
                setup: {
                    message: 'Connect your mailbox.',
                    requestedSchema: { type: 'object', properties: { port: { type: 'integer' } } },
                },
            }),
        ).toThrow(CapabilityError);
    });

    it('is read on to the pending request when it can', () => {
        const p = parsePendingCapability({
            nonce: 'a'.repeat(64),
            binding_pubkey: 'k',
            resource_app: 'svc',
            capability: {
                kind: 'mail.mailbox',
                permissions: ['read'],
                resource_label: 'me@example.org',
                request: {},
            },
            setup: {
                message: 'Connect your mailbox.',
                requestedSchema: {
                    type: 'object',
                    properties: { password: { type: 'string' } },
                    required: ['password'],
                },
                secrets: ['password'],
            },
        });
        expect(p.setup?.fields[0].kind).toBe('secret');
        expect(p.setup?.prerequisites).toEqual([]);
    });
});

describe("A capability at Drive's host", () => {
    const { attestDrive } = jest.requireMock('@/services/drive') as { attestDrive: jest.Mock };
    const { attestedDrive, callWithHostKey } = jest.requireMock('@/services/platform-token') as {
        attestedDrive: jest.Mock;
        callWithHostKey: jest.Mock;
    };
    const mintAt = (resourceHost: string) =>
        createCapability({ resourceHost, subjectAppId: '3f6d1a0e-0000-4000-8000-000000000001', pending: pending(), expiresUnix: 1_900_000_000 });

    beforeEach(() => {
        attestDrive.mockClear();
        callWithHostKey.mockClear();
        attestedDrive.mockResolvedValue(null);
        answer(200, { capability_id: 'cap-d' });
    });

    it('attests Drive first when this wallet holds no record of it, so Drive is called with its own key', async () => {
        await mintAt('drive.apps.privasys.org');
        expect(attestDrive).toHaveBeenCalledTimes(1);
        expect(attestDrive.mock.invocationCallOrder[0]).toBeLessThan(callWithHostKey.mock.invocationCallOrder[0]);
    });

    it('does not attest again when Drive is already attested at that host', async () => {
        attestedDrive.mockResolvedValue({ host: 'drive.apps.privasys.org', appId: 'a' });
        await mintAt('drive.apps.privasys.org');
        expect(attestDrive).not.toHaveBeenCalled();
    });

    it('does not attest Drive for another service', async () => {
        await mintAt('connector.apps.privasys.org');
        expect(attestDrive).not.toHaveBeenCalled();
        expect(callWithHostKey).toHaveBeenCalledTimes(1);
    });

    it('stops, with no call at all, when attesting Drive fails', async () => {
        attestDrive.mockRejectedValueOnce(new Error('Drive enclave attestation failed'));
        await expect(mintAt('drive.apps.privasys.org')).rejects.toThrow('attestation failed');
        expect(callWithHostKey).not.toHaveBeenCalled();
    });
});
