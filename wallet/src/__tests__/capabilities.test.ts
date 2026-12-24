// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What the wallet will and will not put on a capability screen.
 *
 * The screen grants an app durable authority over the holder's data, so
 * everything on it must be something the wallet either verified itself or can
 * describe from its own closed vocabulary. A request that supplies its own
 * words is the same phishing surface as one that supplies its own name, and it
 * cannot be translated into the other 24 locales either.
 */

jest.mock('../../modules/native-ratls/src/index', () => ({ makeRaTlsFetch: jest.fn() }));
// The attestation service reaches for native modules on import; a mint only
// asks it to make sure an attestation is in place.
jest.mock('@/services/wia', () => ({ ensureWia: jest.fn(async () => null) }));
jest.mock('@/services/platform-token', () => ({ attestedDrive: jest.fn(async () => null) }));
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

import {
    parsePendingCapability,
    expiryFor,
    CapabilityError,
    PERMISSIONS,
} from '@/services/capabilities';
import { attestationMatchesResolution } from '@/services/app-resolve';

const valid = () => ({
    nonce: 'a'.repeat(64),
    binding_pubkey: 'YmluZGluZy1rZXk=',
    resource_app: 'privasys-drive',
    capability: {
        kind: 'storage.folder',
        permissions: ['read', 'write'],
        resource_label: 'Harness',
        request: { folder: 'Harness' },
    },
});

describe('parsePendingCapability', () => {
    it('accepts a well-formed request', () => {
        const p = parsePendingCapability(valid());
        expect(p.capability.kind).toBe('storage.folder');
        expect(p.capability.permissions).toEqual(['read', 'write']);
        expect(p.capability.resource_label).toBe('Harness');
        expect(p.capability.request).toEqual({ folder: 'Harness' });
    });

    // An assistant reaching the holder's AI scope asks for files.ai, read
    // only, and the wallet has its own words for it in every language.
    it('accepts files.ai, and every locale explains it', () => {
        const r = valid();
        r.capability.kind = 'files.ai';
        r.capability.permissions = ['read'];
        expect(parsePendingCapability(r).capability.kind).toBe('files.ai');
        const dir = require('path').join(__dirname, '..', 'i18n', 'locales');
        for (const f of require('fs').readdirSync(dir)) {
            const j = JSON.parse(require('fs').readFileSync(require('path').join(dir, f), 'utf8'));
            expect(j.capability.explain.files.ai).toBeTruthy();
            expect(j.capability.resourceLineByKind['files.ai']).toBeTruthy();
        }
    });

    // An assistant opening links shared with the holder asks for files.links,
    // read only, and the wallet has its own words for it in every language.
    it('accepts files.links for reading, and every locale explains it', () => {
        const r = valid();
        r.capability.kind = 'files.links';
        r.capability.permissions = ['read'];
        expect(parsePendingCapability(r).capability.kind).toBe('files.links');
        const dir = require('path').join(__dirname, '..', 'i18n', 'locales');
        for (const f of require('fs').readdirSync(dir)) {
            const j = JSON.parse(require('fs').readFileSync(require('path').join(dir, f), 'utf8'));
            expect(j.capability.explain.files.links).toBeTruthy();
            expect(j.capability.resourceLineByKind['files.links']).toBeTruthy();
        }
    });

    // The card says the app can change nothing, so anything wider than reading
    // is refused rather than minted, and so is asking for nothing.
    it.each([[[]], [['read', 'write']], [['write']], [['read', 'read']], [['delete']]])(
        'refuses files.links asking for %j',
        (perms) => {
            const r = valid();
            r.capability.kind = 'files.links';
            r.capability.permissions = perms as string[];
            expect(() => parsePendingCapability(r)).toThrow();
        },
    );

    it('lets files.links last 90 days, set by the wallet', () => {
        const now = Date.UTC(2026, 11, 24);
        expect(expiryFor('files.links', now)).toBe(now / 1000 + 90 * 24 * 60 * 60);
    });

    // An unknown kind has no wallet-owned explanation, so there is no honest
    // screen to draw for it. Refuse rather than render the raw string.
    it('refuses a kind it cannot explain', () => {
        const r = valid();
        r.capability.kind = 'vault.sign';
        expect(() => parsePendingCapability(r)).toThrow(CapabilityError);
    });

    it('refuses a permission outside the closed vocabulary', () => {
        const r = valid();
        r.capability.permissions = ['read', 'administer'];
        expect(() => parsePendingCapability(r)).toThrow(/cannot describe/);
    });

    it('refuses a request asking for nothing', () => {
        const r = valid();
        r.capability.permissions = [];
        expect(() => parsePendingCapability(r)).toThrow(/no permissions/);
    });

    // The binding key is the credential being authorised. Without one there is
    // nothing to authorise, and a screen would be describing an empty grant.
    it('refuses a request with no binding key', () => {
        const r = valid();
        r.binding_pubkey = '';
        expect(() => parsePendingCapability(r)).toThrow(/binding key/);
    });

    it('refuses a request that names no resource service', () => {
        const r = valid();
        r.resource_app = '';
        expect(() => parsePendingCapability(r)).toThrow(/resource service/);
    });

    it('refuses a request with no nonce', () => {
        const r = valid();
        r.nonce = '';
        expect(() => parsePendingCapability(r)).toThrow(/nonce/);
    });

    it('refuses a resource label that is blank or only whitespace', () => {
        const r = valid();
        r.capability.resource_label = '   ';
        expect(() => parsePendingCapability(r)).toThrow(/names no resource/);
    });

    it.each([null, undefined, 'nope', 42])('refuses %p', (bad) => {
        expect(() => parsePendingCapability(bad)).toThrow(CapabilityError);
    });

    // The wallet forwards `request` verbatim and never reads it. Inspecting it
    // is the RESOURCE SERVICE's job, which is where the boundary check lives.
    it('forwards an unrecognised request body untouched', () => {
        const r = valid();
        r.capability.request = { folder: 'Harness', somethingElse: { nested: true } } as never;
        expect(parsePendingCapability(r).capability.request).toEqual({
            folder: 'Harness',
            somethingElse: { nested: true },
        });
    });
});

describe('expiry', () => {
    // Chosen by the wallet, never by the requester, so nobody can ask for an
    // unbounded capability.
    it('is a fixed lifetime per kind, from now', () => {
        const now = 1_800_000_000_000;
        expect(expiryFor('storage.folder', now)).toBe(now / 1000 + 90 * 24 * 60 * 60);
    });
});

describe('attestationMatchesResolution', () => {
    const APP = '3f6d1a0e-0000-4000-8000-000000000001';
    const oids = (hex: string) => [{ oid: '1.3.6.1.4.1.65230.4.1', label: 'app id', value_hex: hex }];
    const att = (hex: string) => ({ custom_oids: oids(hex) }) as never;

    it('matches when the attested app id is the one resolved', () => {
        expect(attestationMatchesResolution(att('3f6d1a0e000040008000000000000001'), {
            app_id: APP, name: 'd', display_name: 'D', hostname: 'h', image_digest: 'x', is_enclave: true,
        })).toBe(true);
    });

    it('rejects a host that attests as a different app', () => {
        expect(attestationMatchesResolution(att('ffffffff000040008000000000000001'), {
            app_id: APP, name: 'd', display_name: 'D', hostname: 'h', image_digest: 'x', is_enclave: true,
        })).toBe(false);
    });

    // Fails closed. Both values exist on any deployed app, so an absence means
    // something is wrong rather than something is old.
    it('fails closed when either side has no app id', () => {
        expect(attestationMatchesResolution(att(''), {
            app_id: APP, name: 'd', display_name: 'D', hostname: 'h', image_digest: 'x', is_enclave: true,
        })).toBe(false);
        expect(attestationMatchesResolution(att('3f6d1a0e000040008000000000000001'), {
            name: 'd', display_name: 'D', hostname: 'h', image_digest: 'x', is_enclave: true,
        })).toBe(false);
        expect(attestationMatchesResolution(null, null)).toBe(false);
    });
});

describe('the permission vocabulary', () => {
    // Adding one is a wallet change with 25 translations, deliberately: it is a
    // new sentence about the holder's data.
    it('is exactly read, write and delete', () => {
        expect([...PERMISSIONS]).toEqual(['read', 'write', 'delete']);
    });
});

describe("Looking at grants at Drive's host without the holder's act", () => {
    it('asks for no key and attests nothing when Drive was never attested here', async () => {
        const { listCapabilities, NoKeyError } = jest.requireActual('@/services/capabilities') as typeof import('@/services/capabilities');
        const { attestDrive } = jest.requireMock('@/services/drive') as { attestDrive: jest.Mock };
        await expect(listCapabilities('drive.apps.privasys.org', undefined, { interactive: false })).rejects.toBeInstanceOf(NoKeyError);
        expect(attestDrive).not.toHaveBeenCalled();
    });
});
