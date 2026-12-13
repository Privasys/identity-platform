// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => 'as-token') }));
jest.mock('../../modules/native-ratls/src/index', () => {
    class RaTlsError extends Error {
        kind?: string;
        constructor(r: { error: string; kind?: string }) {
            super(r.error);
            this.kind = r.kind;
        }
    }
    return { verifyQuote: jest.fn(), RaTlsError };
});
jest.mock('@/services/vault-reshare', () => ({ devVaultReleaseFor: jest.fn() }));

import { RaTlsError, verifyQuote } from '../../modules/native-ratls/src/index';
import { getAttestationServerToken } from '../services/app-attest';
import { sha256 } from '@/services/crypto';
import {
    claimsTestPlatform,
    implicitBillingId,
    PROD_AUDIENCE,
    TEST_AUDIENCE,
    verifyDevGroup,
} from '@/services/vault-dev-check';
import { memberId, type VaultIdentity } from '@/services/vault-identity';
import { devVaultReleaseFor } from '@/services/vault-reshare';
import { bytesToHex } from '@/utils/encoding';

const TEST_BILLING = implicitBillingId(TEST_AUDIENCE);
const PROD_BILLING = implicitBillingId(PROD_AUDIENCE);
const DEV_BUILD = '0d'.repeat(32);

/** A vault identity that agrees with itself (vault-identity checkIdentity), on `build` and `billing`. */
function identity(seed: number, billing: string, build = DEV_BUILD): VaultIdentity {
    const pub = new Uint8Array(65).fill(seed);
    pub[0] = 0x04;
    const pubHex = bytesToHex(pub);
    const id = memberId(pubHex) as string;
    const quote = new Uint8Array(48 + 384);
    quote[0] = 3; // version 3, TEE type 0 (SGX)
    quote.set(Buffer.from(build, 'hex'), 48 + 64);
    quote.set(sha256(new TextEncoder().encode(`privasys-vault-identity-v1\n${id}\n${billing}`)), 48 + 320);
    return { member_id: id, member_public_key: pubHex, billing_id: billing, mrenclave: build, quote_b64: Buffer.from(quote).toString('base64url') };
}

/** What the attestation servers answer for an identity: its quote's build and report data. */
function confirmed(id: VaultIdentity) {
    const q = Buffer.from(id.quote_b64, 'base64url');
    return {
        valid: true,
        tee_type: 'sgx',
        status: 'OK',
        mrenclave: q.subarray(48 + 64, 48 + 96).toString('hex'),
        report_data: q.subarray(48 + 320, 48 + 384).toString('hex'),
    };
}

const a = identity(1, TEST_BILLING);
const b = identity(2, TEST_BILLING);

beforeEach(() => {
    (verifyQuote as jest.Mock).mockReset();
    (verifyQuote as jest.Mock).mockImplementation(async (quote: string) => confirmed([a, b].find((i) => i.quote_b64 === quote) as VaultIdentity));
    (devVaultReleaseFor as jest.Mock).mockReset();
    (devVaultReleaseFor as jest.Mock).mockResolvedValue({ version: 'v0.57.0', url: 'u', dev: true });
    (getAttestationServerToken as jest.Mock).mockResolvedValue('as-token');
});

describe('billing ids', () => {
    it('are the vault\'s implicit ones, from the issuer and audience constants', () => {
        const want = (aud: string) => bytesToHex(sha256(new TextEncoder().encode(`privasys-billing-implicit-v0\nhttps://privasys.id\n${aud}`)));
        expect(TEST_BILLING).toBe(want('privasys-platform-test'));
        expect(PROD_BILLING).toBe(want('privasys-platform'));
    });

    it('say the test platform only when one of them is its', () => {
        expect(claimsTestPlatform([PROD_BILLING])).toBe(false);
        expect(claimsTestPlatform([])).toBe(false);
        expect(claimsTestPlatform([PROD_BILLING, TEST_BILLING])).toBe(true);
    });
});

describe('verifyDevGroup', () => {
    it('passes a group whose every member is confirmed: a published dev build on the test platform', async () => {
        await expect(verifyDevGroup([a.member_id, b.member_id], [a, b])).resolves.toEqual({ kind: 'ok' });
        expect(verifyQuote).toHaveBeenCalledTimes(2);
        expect(verifyQuote).toHaveBeenCalledWith(a.quote_b64, 'as-token', DEV_BUILD);
        expect(devVaultReleaseFor).toHaveBeenCalledWith(DEV_BUILD);
    });

    it('refuses a member with the production billing id, before asking any server', async () => {
        const p = identity(3, PROD_BILLING);
        await expect(verifyDevGroup([a.member_id, p.member_id], [a, p])).resolves.toEqual({ kind: 'refused' });
        expect(verifyQuote).not.toHaveBeenCalled();
    });

    it('refuses a member with no identity, or one that does not agree with itself', async () => {
        await expect(verifyDevGroup([a.member_id, b.member_id], [a])).resolves.toEqual({ kind: 'refused' });
        await expect(verifyDevGroup([a.member_id], [{ ...a, mrenclave: '0e'.repeat(32) }])).resolves.toEqual({ kind: 'refused' });
        await expect(verifyDevGroup([], [a])).resolves.toEqual({ kind: 'refused' });
        await expect(verifyDevGroup([a.member_id], undefined)).resolves.toEqual({ kind: 'refused' });
    });

    it('refuses a quote the servers reject or find invalid', async () => {
        for (const kind of ['as_rejected', 'quote_invalid', 'config']) {
            (verifyQuote as jest.Mock).mockRejectedValueOnce(new RaTlsError({ error: 'no', kind } as never));
            await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'refused' });
        }
    });

    it('refuses an answer whose build or report data is not the identity\'s', async () => {
        (verifyQuote as jest.Mock).mockResolvedValueOnce({ ...confirmed(a), mrenclave: '0e'.repeat(32) });
        await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'refused' });
        (verifyQuote as jest.Mock).mockResolvedValueOnce({ ...confirmed(a), report_data: confirmed(b).report_data });
        await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'refused' });
    });

    it('refuses a confirmed build that is no published dev build (a production build included)', async () => {
        (devVaultReleaseFor as jest.Mock).mockResolvedValue(null);
        await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'refused' });
    });

    it('could not check without a token, with the servers or GitHub unreachable', async () => {
        (getAttestationServerToken as jest.Mock).mockResolvedValueOnce('');
        await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'unreachable' });
        for (const kind of ['as_unreachable', 'device_unattested']) {
            (verifyQuote as jest.Mock).mockRejectedValueOnce(new RaTlsError({ error: 'no', kind } as never));
            await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'unreachable' });
        }
        (devVaultReleaseFor as jest.Mock).mockRejectedValueOnce(new Error('offline'));
        await expect(verifyDevGroup([a.member_id], [a])).resolves.toEqual({ kind: 'unreachable' });
    });

    it('refuses when one member could not be checked and another is refused', async () => {
        (verifyQuote as jest.Mock)
            .mockRejectedValueOnce(new RaTlsError({ error: 'no', kind: 'as_unreachable' } as never))
            .mockRejectedValueOnce(new RaTlsError({ error: 'no', kind: 'as_rejected' } as never));
        await expect(verifyDevGroup([a.member_id, b.member_id], [a, b])).resolves.toEqual({ kind: 'refused' });
    });
});
