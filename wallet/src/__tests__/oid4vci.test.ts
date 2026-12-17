// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Getting verifier credentials (OpenID4VCI): the device statement and the
 * key attestation hash as the verifier and privasys.id compute them, what one
 * Face ID may sign, and an answer kept only when every credential is bound to
 * a key this request made.
 */

jest.mock('react-native', () => ({ Platform: { OS: 'android' } }));
jest.mock('../../modules/native-keys/src/index', () => ({}));
jest.mock('../services/attribute-verifier', () => {
    class AttributeVerifierError extends Error {
        status: number;
        body: unknown;
        constructor(status: number, message: string, body?: unknown) {
            super(message);
            this.status = status;
            this.body = body;
        }
    }
    // canonicalJson stands in for RFC 8785 here: sorted keys, no whitespace.
    const canonicalJson = (v: unknown): string =>
        Array.isArray(v)
            ? `[${v.map(canonicalJson).join(',')}]`
            : v && typeof v === 'object'
              ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`).join(',')}}`
              : JSON.stringify(v);
    return { AttributeVerifierError, postToAttributeVerifier: jest.fn(), canonicalJson };
});
jest.mock('../services/credential-keys', () => {
    const actual = jest.requireActual('../services/credential-keys');
    return { ...actual, makeHolderKey: jest.fn(), signWithHolderKey: jest.fn(async () => new Uint8Array(64).fill(7)), deleteHolderKey: jest.fn(async () => undefined), endHolderKeyWindow: jest.fn(async () => undefined) };
});
jest.mock('../services/credential-store', () => ({
    putCredential: jest.fn(async (e: object) => ({ ...e, id: 'f'.repeat(32), bound: false, storedAt: 1 })),
    removeCredential: jest.fn(async () => undefined),
}));
jest.mock('../services/key-attestation', () => ({
    ...jest.requireActual('../services/key-attestation'),
    iosKeyAttestation: jest.fn(async () => 'a.b.c'),
}));
jest.mock('../../modules/app-attest/src/index', () => ({}));
jest.mock('../services/privasys-id', () => ({ ensurePrivasysSession: jest.fn() }));
jest.mock('@/stores/auth', () => ({ useAuthStore: { getState: () => ({}) } }));
jest.mock('../services/wia', () => ({
    ensureWia: jest.fn(async () => 'wia-jwt'),
    signForVerifier: jest.fn(),
    verifierDevicePublicKey: jest.fn(async () => 'BHB1Yg'),
}));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn() }));

import { AttributeVerifierError, postToAttributeVerifier } from '../services/attribute-verifier';
import { deleteHolderKey, endHolderKeyWindow, jwkOf, makeHolderKey, mlDsaJwkOf, thumbprintOf, type HolderKey } from '../services/credential-keys';
import { putCredential, removeCredential } from '../services/credential-store';
import { keyAttestationClientDataHash } from '../services/key-attestation';
import {
    credentialPayload,
    credentialStatement,
    IssuanceRefused,
    PoolSigner,
    requestCredentials,
    sourceJtiOf,
} from '../services/oid4vci';
import { signForVerifier } from '../services/wia';
import { bytesToBase64url } from '@/utils/encoding';

const post = postToAttributeVerifier as jest.Mock;

/** A holder key with a real P-256 shape (a fake point, the right lengths). */
function key(n: number): HolderKey {
    const p = new Uint8Array(65).fill(n);
    p[0] = 0x04;
    const jwk = jwkOf(bytesToBase64url(p));
    return { id: `privasys.cred-holder.${n.toString(16).padStart(32, '0')}`, alg: 'ES256', jwk, thumbprint: thumbprintOf(jwk), chain: ['bGVhZg==', 'cm9vdA=='] };
}

const b64json = (v: unknown) => bytesToBase64url(new TextEncoder().encode(JSON.stringify(v)));
/** A credential as the verifier issues it: general JSON serialization, two signatures. */
const credentialFor = (k: HolderKey, exp = 2_000_000_000) => ({
    payload: b64json({ cnf: { jwk: k.jwk }, exp, vct: 'https://vct.privasys.org/verified-attributes/v1' }),
    signatures: [
        { protected: b64json({ alg: 'ES256' }), header: { disclosures: ['d1'] }, signature: 'sig1' },
        { protected: b64json({ alg: 'ML-DSA-65' }), signature: 'sig2' },
    ],
});
const disclosure = (name: string, value: string) => b64json(['salt', name, value]);
const SOURCE = { payload: 'p', signatures: [{ protected: 'h', header: { disclosures: [disclosure('email', 'a@b'), disclosure('jti', 'src-1')] }, signature: 's' }] };

let made: HolderKey[];
beforeEach(() => {
    jest.clearAllMocks();
    made = [];
    let n = 1;
    (makeHolderKey as jest.Mock).mockImplementation(async () => {
        const k = key(n++);
        made.push(k);
        return k;
    });
    // A DER ECDSA signature of two 32-byte integers.
    const der = new Uint8Array([0x30, 0x44, 0x02, 0x20, ...new Array(32).fill(1), 0x02, 0x20, ...new Array(32).fill(2)]);
    (signForVerifier as jest.Mock).mockResolvedValue(bytesToBase64url(der));
});

describe('what the verifier and privasys.id compute', () => {
    it('signs the device statement exactly as the verifier\'s test vector', () => {
        expect(credentialStatement(['proof-one', 'proof-two'], 'source-jti')).toBe(
            '{"op":"credential","proofs":["0BUERyWCiqMEkH-5rUj8AZYWh5ANlOHMQvMbipMjuxM","jKor-3lTJ3LTld5wd2xuvv1hioOhDXIq4bNNvC533Wo"],"source":"source-jti"}',
        );
    });

    it('hashes the key attestation client data as privasys.id\'s vector', () => {
        const h = keyAttestationClientDataHash('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', 'cn-1');
        expect(Buffer.from(h).toString('hex')).toBe('24d73d91e84807161da9798421dce70152694a1e3df6f25362e409c7d36e7343');
    });

    it('reads a source proof\'s jti from its disclosures, and refuses one without', () => {
        expect(sourceJtiOf(SOURCE)).toBe('src-1');
        expect(() => sourceJtiOf({ signatures: [{ header: { disclosures: [disclosure('email', 'a@b')] } }] })).toThrow('no jti');
        expect(() => sourceJtiOf('compact.string.form')).toThrow('no jti');
    });

    it('reads a credential\'s holder key and expiry from its issuer-signed part, in general JSON only', () => {
        const k = key(9);
        expect(credentialPayload(credentialFor(k, 123))).toMatchObject({ cnf: { jwk: k.jwk }, exp: 123 });
        expect(() => credentialPayload('a.b.c~d~')).toThrow('general JSON');
    });
});

describe('what one Face ID may sign', () => {
    it('signs one proof per key of this request, once, then the one device statement over them', async () => {
        const [a, b] = [key(1), key(2)];
        const s = new PoolSigner('https://av.example', 'cn', [a, b]);
        const pa = await s.proof(a, 10);
        await expect(s.proof(a, 10)).rejects.toThrow('not one to sign');
        await expect(s.statement('src')).rejects.toThrow('signed once, over every proof');
        const pb = await s.proof(b, 10);
        const header = JSON.parse(Buffer.from(pa.split('.')[0], 'base64url').toString());
        const payload = JSON.parse(Buffer.from(pa.split('.')[1], 'base64url').toString());
        expect(header).toEqual({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: a.jwk });
        expect(payload).toEqual({ aud: 'https://av.example', iat: 10, nonce: 'cn' });
        const st = await s.statement('src');
        expect(st.statement).toBe(credentialStatement([pa, pb], 'src'));
        expect(Buffer.from(st.sig, 'base64url')).toHaveLength(64);
        await expect(s.statement('src')).rejects.toThrow('signed once');
    });

    it('signs with no key that was not made for this request, nor one whose thumbprint is not its own', async () => {
        const s = new PoolSigner('https://av.example', 'cn', [key(1)]);
        await expect(s.proof(key(5), 10)).rejects.toThrow('not one to sign');
        const forged = { ...key(1), thumbprint: 'other' };
        const t = new PoolSigner('https://av.example', 'cn', [forged]);
        await expect(t.proof(forged, 10)).rejects.toThrow('not the one it claims');
        expect(() => new PoolSigner('a', 'n', [])).toThrow();
        expect(() => new PoolSigner('a', 'n', [key(1), key(2), key(3), key(4)])).toThrow();
    });
});

describe('a credential request', () => {
    const answerWith = (credentials: (keys: HolderKey[]) => unknown) =>
        post.mockImplementation(async (path: string) => {
            if (path === '/oid4vci/nonce') return { c_nonce: 'cn-1' };
            return { credentials: credentials(made) };
        });

    it('sends the proofs, attestations, source proof, device signature and WIA, and keeps what comes back', async () => {
        answerWith((keys) => keys.map((k) => ({ credential: credentialFor(k) })).reverse());
        const kept = await requestCredentials({ audience: 'https://av.example', sourceProof: SOURCE, count: 2, nowSeconds: () => 100 });
        expect(kept).toHaveLength(2);
        const body = post.mock.calls.find((c) => c[0] === '/oid4vci/credential')![1];
        expect(body.credential_configuration_id).toBe('verified-attributes');
        expect(body.proofs.jwt).toHaveLength(2);
        expect(body.key_attestations).toEqual([made[0].chain, made[1].chain]);
        expect(body.source_proof).toBe(SOURCE);
        expect(body.device).toEqual({ pub: 'BHB1Yg', sig: expect.any(String) });
        expect(body.wia).toBe('wia-jwt');
        // Order does not bind: each is kept with the key it is bound to.
        const stored = (putCredential as jest.Mock).mock.calls.map((c) => c[0]);
        expect(stored.map((e: { holderKey: string }) => e.holderKey).sort()).toEqual(made.map((k) => k.id).sort());
        expect(stored.every((e: { source: string; appId: string }) => e.source === 'src-1' && e.appId === '')).toBe(true);
        // Each is kept as the object the verifier signed, every signed string unchanged.
        const keptText = (putCredential as jest.Mock).mock.calls.map((c) => JSON.parse(c[1]));
        for (const k of made) expect(keptText).toContainEqual(credentialFor(k));
        expect(deleteHolderKey).not.toHaveBeenCalled();
    });

    it('proves and keeps a credential bound to an ML-DSA-65 key, the proof signed ML-DSA-65', async () => {
        (makeHolderKey as jest.Mock).mockImplementation(async () => {
            const jwk = mlDsaJwkOf(bytesToBase64url(new Uint8Array(1952).fill(3)));
            const k: HolderKey = { id: `privasys.cred-holder.mldsa65.${'a'.repeat(32)}`, alg: 'ML-DSA-65', jwk, thumbprint: thumbprintOf(jwk), chain: ['bGVhZg==', 'cm9vdA=='] };
            made.push(k);
            return k;
        });
        answerWith((keys) => keys.map((k) => ({ credential: credentialFor(k) })));
        const kept = await requestCredentials({ audience: 'https://av.example', sourceProof: SOURCE, count: 1, nowSeconds: () => 100 });
        expect(kept).toHaveLength(1);
        const body = post.mock.calls.find((c) => c[0] === '/oid4vci/credential')![1];
        const header = JSON.parse(Buffer.from(body.proofs.jwt[0].split('.')[0], 'base64url').toString());
        expect(header).toEqual({ alg: 'ML-DSA-65', typ: 'openid4vci-proof+jwt', jwk: made[0].jwk });
    });

    it('keeps nothing when any credential is bound to a key this request did not make', async () => {
        answerWith((keys) => [{ credential: credentialFor(keys[0]) }, { credential: credentialFor(key(77)) }]);
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 2 })).rejects.toMatchObject({ reason: 'mismatch' });
        expect(putCredential).not.toHaveBeenCalled();
        expect((deleteHolderKey as jest.Mock).mock.calls.map((c) => c[0]).sort()).toEqual(made.map((k) => k.id).sort());
    });

    it('keeps nothing when two credentials name the same key, or one has no future expiry', async () => {
        answerWith((keys) => [{ credential: credentialFor(keys[0]) }, { credential: credentialFor(keys[0]) }]);
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 2 })).rejects.toMatchObject({ reason: 'mismatch' });
        answerWith((keys) => [{ credential: credentialFor(keys[0], 50) }]);
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1, nowSeconds: () => 100 })).rejects.toMatchObject({ reason: 'mismatch' });
        expect(putCredential).not.toHaveBeenCalled();
    });

    it('drops every credential kept when the next one cannot be kept', async () => {
        answerWith((keys) => keys.map((k) => ({ credential: credentialFor(k) })));
        (putCredential as jest.Mock)
            .mockResolvedValueOnce({ id: 'a'.repeat(32) })
            .mockRejectedValueOnce(new Error('full'));
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 2 })).rejects.toBeInstanceOf(IssuanceRefused);
        expect(removeCredential).toHaveBeenCalledWith('a'.repeat(32));
    });

    it('answers an invalid nonce once, with new keys, and deletes the old ones', async () => {
        let calls = 0;
        post.mockImplementation(async (path: string) => {
            if (path === '/oid4vci/nonce') return { c_nonce: `cn-${++calls}` };
            if (calls === 1) throw new AttributeVerifierError(400, 'invalid_nonce', { error: 'invalid_nonce' });
            return { credentials: made.slice(-1).map((k) => ({ credential: credentialFor(k) })) };
        });
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1 })).resolves.toHaveLength(1);
        expect(deleteHolderKey).toHaveBeenCalledWith(made[0].id);
        expect(made).toHaveLength(2);
    });

    it.each<[number, string, string]>([
        [409, 'reverify', 'reverify'],
        [403, 'credential_request_denied', 'denied'],
        [429, 'slow_down', 'later'],
        [503, 'temporarily_unavailable', 'unavailable'],
        [400, 'invalid_proof', 'failed'],
    ])('says what a %s %s means, and deletes the keys', async (status, error, reason) => {
        post.mockImplementation(async (path: string) => {
            if (path === '/oid4vci/nonce') return { c_nonce: 'cn' };
            throw new AttributeVerifierError(status, error, { error });
        });
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1 })).rejects.toMatchObject({ reason });
        expect(deleteHolderKey).toHaveBeenCalledWith(made[0].id);
    });
});

describe('a pool fill and the holder keys\' window', () => {
    it('closes the window when it ends, kept or refused', async () => {
        post.mockImplementation(async (path: string) => {
            if (path === '/oid4vci/nonce') return { c_nonce: 'cn' };
            return { credentials: made.map((k) => ({ credential: credentialFor(k) })) };
        });
        await requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1 });
        expect(endHolderKeyWindow).toHaveBeenCalledTimes(1);
        post.mockImplementation(async (path: string) => {
            if (path === '/oid4vci/nonce') return { c_nonce: 'cn' };
            throw new AttributeVerifierError(403, 'denied', { error: 'credential_request_denied' });
        });
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1 })).rejects.toBeInstanceOf(IssuanceRefused);
        expect(endHolderKeyWindow).toHaveBeenCalledTimes(2);
    });

    it('never asks for a holder step-up itself', () => {
        const src = require('fs').readFileSync(require('path').join(__dirname, '../services/oid4vci.ts'), 'utf8');
        expect(src).not.toMatch(/authenticateForSigning\(/);
        expect(src).toMatch(/finally \{\s*await endHolderKeyWindow\(\);/);
    });
});

describe('Before the verifier answers its nonce', () => {
    it('nothing is done on the phone: a 503 there runs no afterNonce and makes no key', async () => {
        const afterNonce = jest.fn(async () => undefined);
        (makeHolderKey as jest.Mock).mockClear();
        post.mockImplementation(async () => {
            throw new AttributeVerifierError(503, 'temporarily_unavailable', { error: 'temporarily_unavailable' });
        });
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1, afterNonce })).rejects.toMatchObject({ reason: 'unavailable' });
        expect(afterNonce).not.toHaveBeenCalled();
        expect(makeHolderKey).not.toHaveBeenCalled();
    });

    it('afterNonce runs once the nonce answered, before the first key', async () => {
        const order: string[] = [];
        const afterNonce = jest.fn(async () => void order.push('afterNonce'));
        (makeHolderKey as jest.Mock).mockImplementationOnce(async () => {
            order.push('key');
            throw new Error('stop here');
        });
        post.mockImplementation(async (path: string) => (path === '/oid4vci/nonce' ? { c_nonce: 'cn' } : {}));
        await expect(requestCredentials({ audience: 'a', sourceProof: SOURCE, count: 1, afterNonce })).rejects.toBeInstanceOf(IssuanceRefused);
        expect(order).toEqual(['afterNonce', 'key']);
    });
});
