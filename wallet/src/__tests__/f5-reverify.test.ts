// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A verifier's "re-verify" answer (F5): the old-format proof or ID receipt the
 * call sent is dropped, and the holder is never shown a failure for it.
 *
 * Read from the verifier's own answer only: status 409 with code "reverify".
 * Never from the text, never from the status alone, and any other refusal is
 * an ordinary error that drops nothing.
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
jest.mock('../../modules/native-ratls/src/index', () => ({ post: jest.fn() }));
jest.mock('../../modules/native-keys/src/index', () => ({
    getPublicKey: jest.fn(async () => ({ publicKey: 'AQ' })),
}));
const mockAttest = jest.fn();
jest.mock('@/services/attribute-verifier', () => {
    const actual = jest.requireActual('@/services/attribute-verifier');
    return { ...actual, attest: (...a: unknown[]) => mockAttest(...a) };
});

import { AttributeVerifierError, reverifiesProof } from '@/services/attribute-verifier';
import { sourceProofFor, thisDeviceBinding } from '@/services/attribute-proofs';
import { VerifierHttpError } from '@/services/kyc-errors';
import { loadKycRecords, retireIvr, saveKycRecord, scrubRetiredArtefacts } from '@/services/kyc';
import { clearRetiredArtefacts, loadRetired, retireIvrRecord, retireProofJti } from '@/services/retired-artefacts';
import { useProfileStore } from '@/stores/profile';

const answer = (o: Record<string, unknown>) => JSON.stringify({ error: 'verify this again', ...o });
const ivrBody = answer({ code: 'reverify', artefact: 'ivr' });

describe('the identity verifier’s answer', () => {
    it('retires the ID receipt only as 409, code "reverify", artefact "ivr"', () => {
        expect(new VerifierHttpError(409, ivrBody).reverifiesIvr).toBe(true);
    });

    it.each([
        ['an answer naming the proof', 409, answer({ code: 'reverify', artefact: 'proof' })],
        ['an answer naming no artefact', 409, answer({ code: 'reverify' })],
        ['an artefact that is neither', 409, answer({ code: 'reverify', artefact: 'IVR' })],
        ['409 without a code', 409, answer({ artefact: 'ivr' })],
        ['409 whose text says reverify', 409, JSON.stringify({ error: 'reverify', artefact: 'ivr' })],
        ['another status', 400, ivrBody],
        ['422', 422, ivrBody],
        ['a body that is not JSON', 409, 'reverify ivr'],
    ])('does not for %s', (_name, status, body) => {
        expect(new VerifierHttpError(status as number, body as string).reverifiesIvr).toBe(false);
    });
});

describe('the attribute verifier’s answer', () => {
    const err = (status: number, body: Record<string, unknown>) => new AttributeVerifierError(status, 'x', body);
    it('drops the proof only as 409, code "reverify", artefact "proof"', () => {
        expect(reverifiesProof(err(409, { code: 'reverify', artefact: 'proof' }))).toBe(true);
    });

    it.each([
        ['an answer naming the ID receipt', err(409, { code: 'reverify', artefact: 'ivr' })],
        ['an answer naming no artefact', err(409, { code: 'reverify' })],
        ['409 whose text says reverify', err(409, { error: 'reverify', artefact: 'proof' })],
        ['another status', err(400, { code: 'reverify', artefact: 'proof' })],
        ['not the verifier’s error', new Error('reverify')],
    ])('does not for %s', (_name, e) => {
        expect(reverifiesProof(e)).toBe(false);
    });
});

const OLD_PROOF = 'aGVhZA.eyJqdGkiOiJvbGQifQ.c2ln';
/** A proof in the form signed since the cut-off, made on another of the holder's devices. */
const NEW_PROOF = JSON.stringify({ payload: 'cA', signatures: [{ protected: 'aA', signature: 'cw' }] });
const OTHER = { verifier: 'google', method: 'oidc', assurance: 'provider', verifiedAt: 1 };

async function profileWithProof(proof = OLD_PROOF, onDevice?: string) {
    const device = onDevice ?? (await thisDeviceBinding());
    useProfileStore.setState({
        profile: {
            attributes: [
                {
                    key: 'email',
                    value: 'holder@example.org',
                    verifications: [
                        { verifier: 'google', method: 'oidc', assurance: 'provider', verifiedAt: 1, proof, proofDevice: device, proofSalt: 's' },
                        OTHER,
                    ],
                },
            ],
        } as any,
    });
}
const verificationsOf = () => useProfileStore.getState().profile!.attributes[0]!.verifications ?? [];

describe('a proof the attribute verifier no longer accepts', () => {
    beforeEach(() => mockAttest.mockReset());
    const elsewhere = () => profileWithProof(NEW_PROOF, 'another-device');

    it('is dropped, and the sign-in goes on without it rather than failing', async () => {
        await elsewhere();
        mockAttest.mockRejectedValue(new AttributeVerifierError(409, 'verify again', { code: 'reverify', artefact: 'proof' }));
        await expect(sourceProofFor('email', 'holder@example.org')).resolves.toBeNull();
        expect(verificationsOf().some((v) => v.proof === NEW_PROOF)).toBe(false);
        // Only that proof: the attribute's other records stay.
        expect(verificationsOf()).toEqual([OTHER]);
    });

    it('is kept when the answer names the ID receipt, or no artefact', async () => {
        for (const body of [{ code: 'reverify', artefact: 'ivr' }, { code: 'reverify' }]) {
            await elsewhere();
            mockAttest.mockRejectedValue(new AttributeVerifierError(409, 'verify again', body));
            await expect(sourceProofFor('email', 'holder@example.org')).resolves.toBeNull();
            expect(verificationsOf().some((v) => v.proof === NEW_PROOF)).toBe(true);
        }
    });

    it('is dropped when the verifier refuses it for good (422: e.g. signed outside its pinned pair)', async () => {
        await elsewhere();
        mockAttest.mockRejectedValue(new AttributeVerifierError(422, 'jose: a signature by a kid outside the pinned pair'));
        await expect(sourceProofFor('email', 'holder@example.org')).resolves.toBeNull();
        expect(verificationsOf().some((v) => v.proof === NEW_PROOF)).toBe(false);
        expect(verificationsOf()).toEqual([OTHER]);
    });

    it.each([
        ['a refusal of the request', new AttributeVerifierError(400, 'material: bad', { error: 'material: bad' })],
        ['a signature check that failed', new AttributeVerifierError(401, 'bad signature')],
        ['the verifier unavailable', new AttributeVerifierError(503, 'unavailable')],
        ['no answer', new AttributeVerifierError(0, 'network')],
    ])('is kept on %s', async (_, e) => {
        await elsewhere();
        mockAttest.mockRejectedValue(e);
        await expect(sourceProofFor('email', 'holder@example.org')).resolves.toBeNull();
        expect(verificationsOf().some((v) => v.proof === NEW_PROOF)).toBe(true);
    });
});

describe('an ID receipt the identity verifier no longer accepts', () => {
    const record = (jti: string, ivr: string) => ({ jti, ivr, fields: {}, salts: {}, verifiedAt: 1 });
    const govAttr = {
        key: 'birthdate_id',
        value: '1990-01-01',
        verifications: [{ verifier: 'privasys-kyc', method: 'kyc_enclave', assurance: 'gov', verifiedAt: 1 }, OTHER],
    };

    beforeEach(() => {
        mockStore.clear();
        useProfileStore.setState({ profile: { attributes: [structuredClone(govAttr)] } as any });
    });

    it('is dropped, and with no ID check left the attributes lose their ID verification', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([record('a', 'old-ivr')]));
        await retireIvr('old-ivr');
        expect(await loadKycRecords()).toEqual([]);
        expect(useProfileStore.getState().profile!.attributes[0]!.verifications).toEqual([OTHER]);
    });

    it('keeps the attributes verified while another ID check remains', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([record('a', 'old-ivr'), record('b', 'new-ivr~tag')]));
        await retireIvr('old-ivr');
        expect((await loadKycRecords()).map((r) => r.jti)).toEqual(['b']);
        expect(useProfileStore.getState().profile!.attributes[0]!.verifications).toHaveLength(2);
    });

    it('changes nothing for a receipt the phone does not hold', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([record('b', 'new-ivr~tag')]));
        await retireIvr('unknown');
        expect(await loadKycRecords()).toHaveLength(1);
        expect(useProfileStore.getState().profile!.attributes[0]!.verifications).toHaveLength(2);
    });
});

describe('where the re-verify answer is read', () => {
    it('retires a receipt only from the verifier’s answer to a call that sent it', () => {
        const fs = jest.requireActual('fs') as typeof import('fs');
        const path = jest.requireActual('path') as typeof import('path');
        const src = fs.readFileSync(path.join(__dirname, '..', 'services/kyc.ts'), 'utf8');
        const calls = src.match(/await retireIvr\(/g) ?? [];
        expect(calls).toHaveLength(1);
        expect(src).toMatch(/if \(failure\.reverifiesIvr && typeof sent === 'string'\) await retireIvr\(sent\);/);
    });
});

describe('what a verifier no longer accepts does not come back', () => {
    const rec = (jti: string, ivr: string) => ({ jti, ivr, fields: {}, salts: {}, verifiedAt: 1 }) as any;
    const kycVerification = { verifier: 'privasys-kyc', method: 'kyc_enclave', assurance: 'gov', verifiedAt: 1 };
    const flush = () => new Promise((r) => setTimeout(r, 0));

    beforeEach(() => {
        mockStore.clear();
        mockAttest.mockReset();
    });

    it('an ID check record from another phone or a backup is not saved again', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([rec('a', 'old-ivr')]));
        useProfileStore.setState({ profile: { attributes: [] } as any });
        await retireIvr('old-ivr');
        await saveKycRecord(rec('a', 'old-ivr'));
        // The same receipt under another record id is refused too.
        await saveKycRecord(rec('a-copy', 'old-ivr'));
        expect(await loadKycRecords()).toEqual([]);
        // A new ID check is saved as usual.
        await saveKycRecord(rec('b', 'new-ivr~tag'));
        expect((await loadKycRecords()).map((r) => r.jti)).toEqual(['b']);
    });

    it('an import that brings back ID verification with no ID check behind it is cleaned', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([rec('a', 'old-ivr')]));
        useProfileStore.setState({ profile: { attributes: [{ key: 'birthdate_id', value: '1990-01-01', verifications: [kycVerification, OTHER] }] } as any });
        await retireIvr('old-ivr');
        // The synced profile puts the old ID verification back.
        useProfileStore.setState({ profile: { attributes: [{ key: 'birthdate_id', value: '1990-01-01', verifications: [kycVerification, OTHER] }] } as any });
        await scrubRetiredArtefacts();
        expect(useProfileStore.getState().profile!.attributes[0]!.verifications).toEqual([OTHER]);
    });

    it('keeps ID verification when a current ID check is held', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([rec('a', 'old-ivr')]));
        useProfileStore.setState({ profile: { attributes: [] } as any });
        await retireIvr('old-ivr');
        await saveKycRecord(rec('b', 'new-ivr~tag'));
        useProfileStore.setState({ profile: { attributes: [{ key: 'birthdate_id', value: '1990-01-01', verifications: [kycVerification] }] } as any });
        await scrubRetiredArtefacts();
        expect(useProfileStore.getState().profile!.attributes[0]!.verifications).toEqual([kycVerification]);
    });

    it('a dropped proof that comes back with the profile is removed again, and only it', async () => {
        await profileWithProof();
        await retireProofJti(OLD_PROOF);
        await flush();
        expect((await loadRetired()).proofJtis).toEqual(['old']);
        // Device sync brings the old proof back.
        await profileWithProof();
        await scrubRetiredArtefacts();
        expect(verificationsOf()).toEqual([OTHER]);
    });

    it('does nothing when nothing was retired', async () => {
        await profileWithProof();
        await scrubRetiredArtefacts();
        expect(verificationsOf()).toHaveLength(2);
    });

    it('is forgotten in the wipe', async () => {
        mockStore.set('privasys.kyc.records', JSON.stringify([rec('a', 'old-ivr')]));
        useProfileStore.setState({ profile: { attributes: [] } as any });
        await retireIvr('old-ivr');
        await clearRetiredArtefacts();
        expect(await loadRetired()).toEqual({ ivrJtis: [], ivrs: [], proofJtis: [] });
    });

    it('is cleaned at the end of every import: device sync, a backup restore, the Drive copy', () => {
        const fs = jest.requireActual('fs') as typeof import('fs');
        const path = jest.requireActual('path') as typeof import('path');
        const read = (f: string) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
        expect(read('services/device-sync.ts').match(/await scrubRetiredArtefacts\(\)/g)).toHaveLength(1);
        expect(read('services/profile-backup.ts').match(/await scrubRetiredArtefacts\(\)/g)).toHaveLength(2);
    });

    it('keeps every retirement made at the same moment', async () => {
        const proof = (jti: string) => `h.${Buffer.from(JSON.stringify({ jti })).toString('base64url')}.s`;
        await Promise.all([retireProofJti(proof('p1')), retireProofJti(proof('p2')), retireIvrRecord('j1', 'i1'), retireProofJti(proof('p3'))]);
        const r = await loadRetired();
        expect(r.proofJtis.sort()).toEqual(['p1', 'p2', 'p3']);
        expect(r.ivrs).toEqual(['i1']);
    });

    it('never records an empty receipt or record id', async () => {
        await retireIvrRecord('', '');
        expect(await loadRetired()).toEqual({ ivrJtis: [], ivrs: [], proofJtis: [] });
    });
});
