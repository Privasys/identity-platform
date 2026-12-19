// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Source proofs and the credential pool: a source proof is kept in its
 * canonical JSON form and given back as its object, the pool fills from each
 * new one with the verifier that signed it as audience, and a fill that fails
 * costs the holder nothing.
 */

jest.mock('../services/oid4vci', () => {
    class IssuanceRefused extends Error {
        constructor(why: string, message: string) {
            super(message);
            Object.assign(this, { ['reason']: why });
        }
    }
    // As the real one: the store is opened only once the nonce answered.
    return {
        IssuanceRefused,
        requestCredentials: jest.fn(async (o: { afterNonce?: () => Promise<void> }) => {
            await o.afterNonce?.();
            return [];
        }),
    };
});
jest.mock('../services/attribute-proofs', () => ({ sourceProofFor: jest.fn() }));
jest.mock('../services/credential-reset', () => ({ openStoreChecked: jest.fn(async () => 'ready') }));
jest.mock('../services/attribute-verifier', () => ({ setSourceProofListener: jest.fn() }));
jest.mock('@/services/wia', () => ({ ensureWia: jest.fn(), signForVerifier: jest.fn(), verifierDevicePublicKey: jest.fn() }));
jest.mock('../../modules/native-ratls/src/index', () => ({}));
jest.mock('../../modules/native-keys/src/index', () => ({}));
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn() }));
jest.mock('@/services/attestation', () => ({ attestEnclave: jest.fn(), inspectAttestation: jest.fn() }));

import { setSourceProofListener } from '../services/attribute-verifier';
import { sourceProofFor } from '../services/attribute-proofs';
import { fillPoolForValue, fillPoolFrom, issuerOf, KEPT_CHECK_BACKOFF_MS, startCredentialPool } from '../services/credential-pool';
import { openStoreChecked as openStore } from '../services/credential-reset';
import { IssuanceRefused, requestCredentials } from '../services/oid4vci';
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
        expect(requestCredentials).toHaveBeenCalledWith(expect.objectContaining({ audience: 'https://av.example', sourceProof: p }));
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

describe('A verifier that does not issue yet (503 at its nonce)', () => {
    it('leaves the phone untouched: the store is not opened, so no key is made', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        (requestCredentials as jest.Mock).mockRejectedValueOnce(new IssuanceRefused('unavailable', '503'));
        await fillPoolFrom(source('https://av.example'));
        expect(openStore).not.toHaveBeenCalled();
        warn.mockRestore();
    });

    it('is not asked again by the next source check for an hour, and is after', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        // Past any back-off an earlier test left.
        const t0 = Date.now() + 2 * 60 * 60 * 1000;
        const now = jest.spyOn(Date, 'now').mockReturnValue(t0);
        (requestCredentials as jest.Mock).mockRejectedValueOnce(new IssuanceRefused('unavailable', '503'));
        await fillPoolFrom(source('https://av.example'));
        (requestCredentials as jest.Mock).mockClear();
        now.mockReturnValue(t0 + 59 * 60 * 1000);
        await fillPoolFrom(source('https://av.example'));
        expect(requestCredentials).not.toHaveBeenCalled();
        now.mockReturnValue(t0 + 61 * 60 * 1000);
        await fillPoolFrom(source('https://av.example'));
        expect(requestCredentials).toHaveBeenCalledTimes(1);
        now.mockRestore();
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

describe('a pool that ran out, filled from the check the wallet keeps', () => {
    const AV = 'https://av.example';
    let quiet: jest.SpyInstance[];
    // Past any back-off an earlier test left.
    const t0 = Date.now() + 5 * 60 * 60 * 1000;
    let clock: jest.SpyInstance;
    beforeEach(() => {
        quiet = [jest.spyOn(console, 'log'), jest.spyOn(console, 'warn')].map((s) => s.mockImplementation(() => undefined));
        clock = jest.spyOn(Date, 'now').mockReturnValue(t0);
    });
    afterEach(() => [...quiet, clock].forEach((s) => s.mockRestore()));

    it('asks the verifier with the kept source proof, and says whether credentials were kept', async () => {
        (sourceProofFor as jest.Mock).mockResolvedValueOnce(source(AV));
        (requestCredentials as jest.Mock).mockResolvedValueOnce([{ id: 'c1' }]);
        expect(await fillPoolForValue('email', 'kept@b.example')).toBe(true);
        expect(sourceProofFor).toHaveBeenCalledWith('email', 'kept@b.example');
        expect(requestCredentials).toHaveBeenCalledWith(expect.objectContaining({ audience: AV, sourceProof: source(AV) }));
    });

    it('asks nothing without a kept check in the current form', async () => {
        (sourceProofFor as jest.Mock).mockResolvedValueOnce(null);
        expect(await fillPoolForValue('email', 'none@b.example')).toBe(false);
        expect(requestCredentials).not.toHaveBeenCalled();
    });

    it('does not ask again within the hour for a check whose fill gave nothing', async () => {
        (sourceProofFor as jest.Mock).mockResolvedValue(source(AV));
        (requestCredentials as jest.Mock).mockResolvedValue([]);
        expect(await fillPoolForValue('email', 'refused@b.example')).toBe(false);
        expect(await fillPoolForValue('email', 'Refused@b.example')).toBe(false);
        expect(requestCredentials).toHaveBeenCalledTimes(1);
        clock.mockReturnValue(t0 + KEPT_CHECK_BACKOFF_MS + 1);
        await fillPoolForValue('email', 'refused@b.example');
        expect(requestCredentials).toHaveBeenCalledTimes(2);
    });

    it('waits for the fill a rebound check started by itself, and starts no other', async () => {
        startCredentialPool();
        const listener = (setSourceProofListener as jest.Mock).mock.calls[0][0] as (p: unknown) => void;
        (requestCredentials as jest.Mock).mockResolvedValueOnce([{ id: 'c1' }]);
        (sourceProofFor as jest.Mock).mockImplementationOnce(async () => {
            listener(source(AV)); // the rebind's answer is a new source proof
            return 'rebound';
        });
        expect(await fillPoolForValue('email', 'elsewhere@b.example')).toBe(true);
        expect(requestCredentials).toHaveBeenCalledTimes(1);
    });
});
