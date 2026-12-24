// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// The dev-build check reaches the native module (vault-dev-check): mocked here.
jest.mock('../../modules/native-ratls/src/index', () => ({ verifyQuote: jest.fn(), RaTlsError: class extends Error {} }));
jest.mock('../services/app-attest', () => ({ getAttestationServerToken: jest.fn(async () => '') }));
jest.mock('@/utils/storage', () => {
    const mockStore: Record<string, string> = {};
    return {
        mockStore,
        getItemAsync: jest.fn(async (k: string) => mockStore[k] ?? null),
        setItemAsync: jest.fn(async (k: string, v: string) => {
            mockStore[k] = v;
        }),
        deleteItemAsync: jest.fn(async (k: string) => {
            delete mockStore[k];
        }),
    };
});


/**
 * The attribute verifier's genesis on an approval card: bound by its target
 * to the genesis relayed beside it, which must agree with the binding
 * throughout; and its image a published release on its own platform.
 */

import { createHash } from 'crypto';

import { AV_APP_IDS, avGenesisTarget, avReleaseFor, readGenesis, type AvGenesis } from '@/services/av-genesis';
import { checkVaultApproval, type ApprovalCheckSummary } from '@/services/vault-approval-check';
import { bindingVaultOp } from '@/services/vault-binding';
import { canonicalPolicy, type VaultIdentity } from '@/services/vault-identity';

const NOW = 1_800_000_000;
const PUBLISHED = '4f9f9b50814e650ce35a431f0c87e7823acdce7988e89e9152e132c8369b1c20';

function identity(pubByte: number, mrenclave = PUBLISHED): VaultIdentity {
    const billing = 'b'.repeat(64);
    const pub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, pubByte)]);
    const id = createHash('sha256').update('privasys-vault-member-v1\n').update(pub).digest('hex');
    const quote = Buffer.alloc(48 + 384 + 16);
    quote.writeUInt16LE(3, 0);
    Buffer.from(mrenclave, 'hex').copy(quote, 48 + 64);
    createHash('sha256').update(`privasys-vault-identity-v1\n${id}\n${billing}`).digest().copy(quote, 48 + 320);
    return { member_id: id, member_public_key: pub.toString('hex'), billing_id: billing, mrenclave, quote_b64: quote.toString('base64url') };
}

const [a, b] = [identity(1), identity(2)].sort((x, y) => (x.member_id < y.member_id ? -1 : 1));

function genesisOf(over: Partial<AvGenesis> = {}): AvGenesis {
    return {
        app_id: AV_APP_IDS.production,
        image_digest: '6015aa09416003050f978f41cc772813da631074bcaf2ae3ec8d5c26d6a23312',
        constellation_id: 'av-prod-1',
        mrenclave: PUBLISHED,
        n: 2,
        members: [
            { member_id: a.member_id, endpoint: 'vault-a.example.org:8443' },
            { member_id: b.member_id, endpoint: 'vault-b.example.org:8443' },
        ],
        handles: ['apps.privasys.org/01972fc623434aacbec9de1ba7699ba5/f5/derive'],
        nonce: 'N'.repeat(43),
        exp: NOW + 600,
        ...over,
    };
}

/** A consistent av_genesis approval, and the challenge it would sign. */
function approval(genesis: unknown = genesisOf(), over: Record<string, unknown> = {}) {
    const g = genesis as AvGenesis;
    const binding = {
        members: [a.member_id, b.member_id],
        op: 'av_genesis',
        handle: g.app_id,
        target: avGenesisTarget(genesisOf()),
        policy_version: 0,
        approver: 'oidc:0:user-1',
        holder_head: '-',
        nonce: 'AAAAAAAAAAAAAAAAAAAAAA',
        exp: NOW + 300,
        ...over,
    } as ApprovalCheckSummary['binding'] & Record<string, any>;
    try {
        binding.target = (over.target as string) ?? avGenesisTarget(g);
    } catch {
        /* a malformed genesis keeps the good target */
    }
    const summary: ApprovalCheckSummary = {
        operation: binding.op,
        handle: binding.handle,
        measurement: binding.target,
        policy_version: binding.policy_version,
        binding,
        member_identities: [a, b],
        genesis,
    };
    const vaultOp = bindingVaultOp({
        members: binding.members,
        op: binding.op as any,
        handle: binding.handle,
        target: binding.target,
        policyVersion: binding.policy_version,
        approver: binding.approver,
        nonce: binding.nonce,
        exp: binding.exp,
    });
    return { vaultOp, summary };
}

describe('An av_genesis approval', () => {
    it('is accepted when the genesis is the one its target binds and agrees with the binding', () => {
        const { vaultOp, summary } = approval();
        const got = checkVaultApproval(vaultOp, summary, NOW);
        expect(got?.avGenesis?.platform).toBe('production');
        expect(got?.avGenesis?.genesis.handles).toEqual(['apps.privasys.org/01972fc623434aacbec9de1ba7699ba5/f5/derive']);
    });

    it('takes its target as hex SHA-256 of the domain line and the RFC 8785 form', () => {
        const g = genesisOf();
        const want = createHash('sha256').update(`privasys-av-genesis/v1\n${canonicalPolicy(g)}`).digest('hex');
        expect(avGenesisTarget(g)).toBe(want);
    });

    it('is refused when the relayed genesis is not the one bound', () => {
        const { vaultOp, summary } = approval();
        summary.genesis = genesisOf({ handles: ['apps.privasys.org/01972fc623434aacbec9de1ba7699ba5/f5/other'] });
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused without its genesis', () => {
        const { vaultOp, summary } = approval();
        delete summary.genesis;
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused for an app that is not one of the two attribute verifiers', () => {
        const g = genesisOf({ app_id: '11111111-2222-4333-8444-555555555555' });
        const { vaultOp, summary } = approval(g);
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused when the binding handle is not the genesis app id', () => {
        const { vaultOp, summary } = approval(genesisOf(), { handle: AV_APP_IDS.test });
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused when its vaults are not the genesis members', () => {
        const g = genesisOf({ n: 1, members: [{ member_id: a.member_id, endpoint: 'vault-a.example.org:8443' }] });
        const { vaultOp, summary } = approval(g);
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused when the vaults run another build than the genesis names', () => {
        const g = genesisOf({ mrenclave: 'c'.repeat(64) });
        const { vaultOp, summary } = approval(g);
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused at a policy version other than 0', () => {
        const { vaultOp, summary } = approval(genesisOf(), { policy_version: 1 });
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('is refused when the genesis expires before the approval', () => {
        const g = genesisOf({ exp: NOW + 100 });
        const { vaultOp, summary } = approval(g);
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });

    it('carries no genesis on any other operation', () => {
        const { vaultOp, summary } = approval(genesisOf(), { op: 'promote', handle: 'vaults/x/k', policy_version: 4, target: '09'.repeat(32) });
        summary.operation = 'promote';
        expect(checkVaultApproval(vaultOp, summary, NOW)).toBeNull();
    });
});

describe('A genesis object', () => {
    it('is read only with exactly its fields', () => {
        expect(readGenesis(genesisOf())).not.toBeNull();
        expect(readGenesis({ ...genesisOf(), extra: 1 })).toBeNull();
    });

    it('needs its members sorted and counted, and its handles sorted', () => {
        const g = genesisOf();
        expect(readGenesis({ ...g, members: [...g.members].reverse() })).toBeNull();
        expect(readGenesis({ ...g, n: 3 })).toBeNull();
        expect(readGenesis({ ...g, handles: ['apps.privasys.org/01972fc623434aacbec9de1ba7699ba5/f5/derive', 'apps.privasys.org/01972fc623434aacbec9de1ba7699ba5/data/x'] })).toBeNull();
    });

    it('needs a dashed lowercase app id and 64-hex digests', () => {
        expect(readGenesis(genesisOf({ app_id: AV_APP_IDS.production.toUpperCase() }))).toBeNull();
        expect(readGenesis(genesisOf({ image_digest: 'sha256:' + 'a'.repeat(64) }))).toBeNull();
    });
});

describe("The verifier's release", () => {
    const releases = [
        { tag_name: 'v0.1.13-dev', prerelease: true, draft: false, body: '| **Workload image digest** | `sha256:' + 'd'.repeat(64) + '` |' },
        { tag_name: 'v0.1.11', prerelease: false, draft: false, body: '| **Workload image digest** | `sha256:' + 'e'.repeat(64) + '` |' },
    ];
    beforeEach(() => {
        (global as any).fetch = jest.fn(async () => ({ ok: true, json: async () => releases }));
    });

    it('is a full release for production, by its workload image digest', async () => {
        expect((await avReleaseFor('e'.repeat(64), 'production'))?.tag).toBe('v0.1.11');
        expect(await avReleaseFor('d'.repeat(64), 'production')).toBeNull();
    });

    it('is a -dev prerelease for the test platform', async () => {
        expect((await avReleaseFor('d'.repeat(64), 'test'))?.tag).toBe('v0.1.13-dev');
        expect(await avReleaseFor('e'.repeat(64), 'test')).toBeNull();
    });

    it('could not be checked when GitHub does not answer', async () => {
        (global as any).fetch = jest.fn(async () => ({ ok: false, status: 503 }));
        await expect(avReleaseFor('e'.repeat(64), 'production')).rejects.toThrow();
    });
});

describe('The shared av_genesis vector (attribute verifier 6d3e90f, CLI b99df72)', () => {
    const genesis = {
        app_id: '304e0fe6-2f80-473a-a8c7-68916de8db65',
        constellation_id: 'c-test',
        exp: 1797300600,
        handles: ['apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive'],
        image_digest: '5a'.repeat(32),
        members: [
            { endpoint: '198.51.100.1:54330', member_id: '11'.repeat(32) },
            { endpoint: '198.51.100.2:54330', member_id: '22'.repeat(32) },
            { endpoint: '198.51.100.3:54330', member_id: '33'.repeat(32) },
        ],
        mrenclave: '6b'.repeat(32),
        n: 3,
        nonce: 'c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0',
    };

    it('reads, and gives the agreed target', () => {
        const g = readGenesis(genesis);
        expect(g).not.toBeNull();
        expect(avGenesisTarget(g!)).toBe('f25664d42c1600c63e306badc04eba6ffafe25c003068dbfb62ccdd456662065');
    });

    it('binds to the agreed vault_op', () => {
        expect(
            bindingVaultOp({
                members: genesis.members.map((m) => m.member_id),
                op: 'av_genesis',
                handle: genesis.app_id,
                target: 'f25664d42c1600c63e306badc04eba6ffafe25c003068dbfb62ccdd456662065',
                policyVersion: 0,
                approver: 'oidc:0:owner-sub-example',
                nonce: 'AAECAwQFBgcICQoLDA0ODw',
                exp: 1797300300,
            }),
        ).toBe('OxyKWTrZKIQnMsjXW6_s7c893QxGEGa-spJItkPt3iI');
    });
});
