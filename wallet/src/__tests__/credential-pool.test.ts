// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Source proofs and the credential pool: a source proof is kept in its
 * canonical JSON form and given back as its object, the pool fills from each
 * new one with the verifier that signed it as audience, and a fill that fails
 * costs the holder nothing.
 */

jest.mock('../services/oid4vci', () => ({ requestCredentials: jest.fn(async () => []) }));
jest.mock('../services/credential-reset', () => ({ openStoreChecked: jest.fn(async () => 'ready') }));
jest.mock('../services/attribute-verifier', () => ({ setSourceProofListener: jest.fn() }));
jest.mock('@/services/wia', () => ({ ensureWia: jest.fn(), signForVerifier: jest.fn(), verifierDevicePublicKey: jest.fn() }));
jest.mock('../../modules/native-ratls/src/index', () => ({}));
jest.mock('../../modules/native-keys/src/index', () => ({}));
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn() }));
jest.mock('@/services/attestation', () => ({ attestEnclave: jest.fn(), inspectAttestation: jest.fn() }));

import { setSourceProofListener } from '../services/attribute-verifier';
import { fillPoolFrom, issuerOf, startCredentialPool } from '../services/credential-pool';
import { openStoreChecked as openStore } from '../services/credential-reset';
import { requestCredentials } from '../services/oid4vci';
import { bytesToBase64url } from '@/utils/encoding';

const b64json = (v: unknown) => bytesToBase64url(new TextEncoder().encode(JSON.stringify(v)));
const source = (iss: unknown) => ({ payload: b64json({ iss, exp: 2, iat: 1, vct: 'v', source: 'privasys_mail' }), signatures: [{ protected: 'p', signature: 's' }] });

beforeEach(() => jest.clearAllMocks());

describe('a source proof', () => {
    it('names its verifier as an https origin, or nothing', () => {
        expect(issuerOf(source('https://privasys-attribute-verifier.apps.test.privasys.org'))).toBe('https://privasys-attribute-verifier.apps.test.privasys.org');
        expect(issuerOf(source('http://av.example'))).toBeNull();
        expect(issuerOf(source('https://av.example/path'))).toBeNull();
        expect(issuerOf(source(7))).toBeNull();
        expect(issuerOf('compact.string.form')).toBeNull();
    });

});

describe('the credential pool', () => {
    it('fills from each new source proof, with its verifier as audience', async () => {
        startCredentialPool();
        const listener = (setSourceProofListener as jest.Mock).mock.calls[0][0] as (p: unknown) => void;
        const p = source('https://av.example');
        listener(p);
        await fillPoolFrom(p);
        expect(openStore).toHaveBeenCalled();
        expect(requestCredentials).toHaveBeenCalledWith({ audience: 'https://av.example', sourceProof: p });
    });

    it('asks for nothing from a source proof without an https issuer', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        await fillPoolFrom(source('http://av.example'));
        expect(requestCredentials).not.toHaveBeenCalled();
        warn.mockRestore();
    });

    it('never throws when a fill fails', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        (requestCredentials as jest.Mock).mockRejectedValueOnce(new Error('denied'));
        await expect(fillPoolFrom(source('https://av.example'))).resolves.toBeUndefined();
        expect(warn).toHaveBeenCalledWith(expect.stringMatching(/no credentials this time/));
        warn.mockRestore();
    });
});

describe('At start-up', () => {
    it('the app starts the pool, so a source check fills it', () => {
        // A source check, not a render: the layout pulls in the whole app.
        const src = require('fs').readFileSync(require('path').join(__dirname, '../routes/_layout.tsx'), 'utf8') as string;
        expect(src).toMatch(/^\s*startCredentialPool\(\);/m);
    });
});
