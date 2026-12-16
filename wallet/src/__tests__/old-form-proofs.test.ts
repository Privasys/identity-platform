// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Proofs signed before the attribute verifier's cut-off are dropped once it
 * has passed (it says so by listing its old key as retired), and never before:
 * a check then would only give an old-form proof again.
 */

jest.mock('expo-crypto', () => ({ getRandomBytes: jest.fn((n: number) => new Uint8Array(n)) }));
const mockStore = new Map<string, string>();
jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (k: string) => mockStore.get(k) ?? null),
    setItemAsync: jest.fn(async (k: string, v: string) => void mockStore.set(k, v)),
    deleteItemAsync: jest.fn(async (k: string) => void mockStore.delete(k)),
}));
jest.mock('@/services/wia', () => ({
    ensureWia: jest.fn(async () => null),
    lastWiaError: () => null,
    verifierDevicePublicKey: jest.fn(async () => 'AQ'),
    signForVerifier: jest.fn(async () => 'AA'),
}));
jest.mock('@/services/encauth', () => ({ derToRawEcdsa: jest.fn() }));
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));
jest.mock('@/services/attestation', () => ({ attestEnclave: jest.fn(), inspectAttestation: jest.fn() }));
jest.mock('../../modules/native-ratls/src/index', () => ({ post: jest.fn(), request: jest.fn() }));
jest.mock('../../modules/native-keys/src/index', () => ({
    getPublicKey: jest.fn(async () => ({ publicKey: 'AQ' })),
}));
const mockPastCutOff = jest.fn();
jest.mock('@/services/attribute-verifier', () => {
    const actual = jest.requireActual('@/services/attribute-verifier');
    return { ...actual, verifierPastCutOff: () => mockPastCutOff(), attest: jest.fn() };
});

import { dropOldFormProofs, isOldFormProof } from '@/services/attribute-proofs';
import { clearRetiredArtefacts, loadRetired } from '@/services/retired-artefacts';
import { useProfileStore } from '@/stores/profile';

const OLD = 'aGVhZA.eyJqdGkiOiJvbGQifQ.c2ln';
const NEW = '{"payload":"e30","signatures":[]}';
const rec = (proof?: string, assurance = 'provider') => ({ verifier: 'mail', method: 'mail_code', assurance, verifiedAt: 1, ...(proof ? { proof } : {}) });

function seed() {
    useProfileStore.setState({
        profile: {
            attributes: [
                { key: 'email', value: 'holder@example.org', verifications: [rec(OLD), rec()] },
                { key: 'email', value: 'other@example.org', verifications: [rec(NEW)] },
                { key: 'given_name', value: 'Ada', verifications: [{ verifier: 'privasys-kyc', method: 'kyc_enclave', assurance: 'gov', verifiedAt: 1 }] },
            ],
        } as any,
    });
}
const verifications = (i: number) => useProfileStore.getState().profile!.attributes[i]!.verifications ?? [];

beforeEach(async () => {
    mockStore.clear();
    mockPastCutOff.mockReset();
    await clearRetiredArtefacts();
    seed();
});

it('tells the old form from the new', () => {
    expect(isOldFormProof(rec(OLD) as any)).toBe(true);
    expect(isOldFormProof(rec(NEW) as any)).toBe(false);
    expect(isOldFormProof(rec() as any)).toBe(false);
    expect(isOldFormProof(rec(OLD, 'none') as any)).toBe(false);
});

it('once the verifier has passed its cut-off, drops only the old-form proofs and remembers them', async () => {
    mockPastCutOff.mockResolvedValue(true);
    expect(await dropOldFormProofs()).toBe(1);
    expect(verifications(0)).toEqual([rec()]);
    expect(verifications(1)).toEqual([rec(NEW)]);
    expect(verifications(2)).toHaveLength(1);
    await new Promise((r) => setTimeout(r, 0));
    expect((await loadRetired()).proofJtis).toContain('old');
});

it('before the cut-off, drops nothing and asks again only a day later', async () => {
    mockPastCutOff.mockResolvedValue(false);
    expect(await dropOldFormProofs()).toBe(0);
    expect(verifications(0)).toHaveLength(2);
    expect(await dropOldFormProofs()).toBe(0);
    expect(mockPastCutOff).toHaveBeenCalledTimes(1);
});

it('when the verifier cannot be read, drops nothing and asks again next time', async () => {
    mockPastCutOff.mockResolvedValue(null);
    expect(await dropOldFormProofs()).toBe(0);
    expect(verifications(0)).toHaveLength(2);
    mockPastCutOff.mockResolvedValue(true);
    expect(await dropOldFormProofs()).toBe(1);
});

it('without an old-form proof, asks the verifier nothing', async () => {
    useProfileStore.setState({ profile: { attributes: [{ key: 'email', value: 'x@example.org', verifications: [rec(NEW)] }] } as any });
    expect(await dropOldFormProofs()).toBe(0);
    expect(mockPastCutOff).not.toHaveBeenCalled();
});
