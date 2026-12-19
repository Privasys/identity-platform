// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { buildViews, machineLimit, normalise, policyDiff, policyFacts } from '@/services/vault-policy-view';
import { canonicalPolicy } from '@/services/vault-identity';

const stepUp = { OidcStepUp: { required_amr: ['webauthn'], operation_bound: true, fresh_for_seconds: 300, binding: 2 } };

/** An app storage key's rules, as the control plane writes them on a v2 constellation. */
function rules(over: Record<string, unknown> = {}) {
    return {
        version: 1,
        principals: {
            owner: { Oidc: { issuer: 'https://privasys.id', sub: 'r2C7Km0L2j0TbNuIPWd2JaxsayWawjP7jvRtMlBzVPw', required_roles: [] } },
            managers: [{ Oidc: { issuer: 'https://privasys.id', sub: '', required_roles: ['privasys-platform-test:app:31b9:approver'] } }],
            auditors: [],
            tees: [{ Tee: { name: 'v0.1.1', measurements: [{ Mrtd: 'aa' }] } }, { Tee: { name: 'v0.1.2', measurements: [{ Mrtd: 'bb' }] } }],
        },
        operations: [
            { ops: ['ExportKey'], principals: ['AnyTee'], requires: [] },
            { ops: ['PromoteProfile'], principals: ['Owner', { Manager: 0 }], requires: [stepUp] },
            { ops: ['UpdatePolicy', 'DeleteKey'], principals: ['Owner', { Manager: 0 }], requires: [stepUp] },
            { ops: ['ExportKey'], principals: ['Owner'], requires: [stepUp] },
        ],
        lifecycle: { ttl_seconds: 7776000, auto_migrate_to_next_attestation_profile: false },
        ...over,
    };
}

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));

describe('what a key\'s rules say', () => {
    it('names the owner, the approvers, the builds and what needs approval', () => {
        const f = policyFacts(rules());
        expect(f.owner).toBe('r2C7Km0L…tMlBzVPw · privasys.id');
        expect(f.approvers).toEqual(['privasys-platform-test:app:31b9:approver · privasys.id']);
        expect(f.builds).toHaveLength(2);
        expect(f.builds[0]).toMatch(/^v0\.1\.1 [0-9a-f]{16}$/);
        expect(f.gates).toEqual({ PromoteProfile: 'approval', UpdatePolicy: 'approval', DeleteKey: 'approval', ExportKey: 'approval' });
        expect(f.followsUpdates).toBe(false);
    });

    it('says an act is open when one rule lets a person do it with no approval', () => {
        const open = rules();
        (open.operations as any[]).push({ ops: ['DeleteKey'], principals: ['Owner'], requires: [] });
        expect(policyFacts(open).gates.DeleteKey).toBe('open');
        // An app's own export is not a person's: it does not make export open.
        expect(policyFacts(rules()).gates.ExportKey).toBe('approval');
    });

    it('counts approvals the vault checks itself, such as a holder\'s phone, as an approval', () => {
        const held = rules();
        (held.principals.managers as any[]).push({ Holder: { holder_id: 'ab'.repeat(32) } });
        const byHolder = { Approvals: { from: [{ Manager: 1 }], min_distinct: 1, distinct_from_proposer: false } };
        (held.operations as any[])[2].requires = [byHolder];
        expect(policyFacts(held).gates.UpdatePolicy).toBe('approval');
        expect(policyFacts(held).gates.DeleteKey).toBe('approval');
        // One that names nobody, or asks for none, is no approval.
        (held.operations as any[])[2].requires = [{ Approvals: { from: [], min_distinct: 1, distinct_from_proposer: false } }];
        expect(policyFacts(held).gates.UpdatePolicy).toBe('open');
        (held.operations as any[])[2].requires = [{ Approvals: { from: [{ Manager: 1 }], min_distinct: 0, distinct_from_proposer: false } }];
        expect(policyFacts(held).gates.UpdatePolicy).toBe('open');
    });

    it('names the providers, each approver by kind, and a person by the provider it is at', () => {
        const withProviders = rules({
            providers: [
                { iss: 'https://privasys.id', aud: 'privasys-platform', subject_claim: 'sub', roles_claim: 'roles', jwks_uri: null, binds: true },
                { iss: 'https://login.microsoftonline.com/tenant/v2.0', aud: 'client-1', subject_claim: 'oid', roles_claim: 'roles', jwks_uri: null, binds: false },
            ],
        });
        const p = withProviders.principals as any;
        p.owner = { Oidc: { issuer: '', sub: 'owner-at-entra-0000000000', required_roles: [], provider: 1 } };
        p.managers = [
            { Oidc: { issuer: '', sub: 'officer-0000000000000000', required_roles: [], provider: 0 } },
            { Holder: { holder_id: 'ab'.repeat(32) } },
            { Credential: { credential_id: 'cred-0000000000000000', public_key: 'pk', label: 'YubiKey of Ada' } },
            { Oidc: { issuer: '', sub: 'nobody', required_roles: [], provider: 7 } },
        ];
        const f = policyFacts(withProviders);
        expect(f.providers).toEqual(['privasys.id (privasys-platform)', 'login.microsoftonline.com/tenant/v2.0 (client-1)']);
        expect(f.owner).toBe('owner-at…00000000 · login.microsoftonline.com/tenant/v2.0 (client-1)');
        expect(f.approverList.map((a) => a.kind)).toEqual(['person', 'phone', 'security-key', 'other']);
        expect(f.approverList[0].label).toBe('officer-…00000000 · privasys.id (privasys-platform)');
        // A security key always shows the start of its credential id next to its label.
        expect(f.approverList[2].label).toBe('YubiKey of Ada · cred-000…00000000');
        // A provider index that names no provider is never read as one.
        expect(f.approverList[3].label).toMatch(/^[0-9a-f]{16}$/);
        expect(policyFacts(rules()).providers).toEqual([]);
    });

    it('tells apart the tenants of one host, and shows a long audience by both ends', () => {
        const entra = (tenant: string, aud = 'client-1') => ({
            iss: `https://login.microsoftonline.com/${tenant}/v2.0`, aud, subject_claim: 'oid', roles_claim: 'roles', jwks_uri: null, binds: false,
        });
        const f = policyFacts(rules({ providers: [entra('9188040d-6c67-4c5b-b112-36a304b66dad'), entra('72f988bf-86f1-41af-91ab-2d7cd011db47', 'a'.repeat(41))] }));
        expect(f.providers).toEqual([
            'login.microsoftonline.com/9188040d…04b66dad/v2.0 (client-1)',
            `login.microsoftonline.com/72f988bf…d011db47/v2.0 (${'a'.repeat(12)}…${'a'.repeat(8)})`,
        ]);
    });

    it('finds the easiest way to change the rules', () => {
        const r = rules();
        (r.principals.managers as any[]).push({ Holder: { holder_id: 'ab'.repeat(32) } });
        const byHolder = { Approvals: { from: [{ Manager: 1 }], min_distinct: 1, distinct_from_proposer: false } };
        (r.operations as any[])[2].requires = [stepUp, byHolder];
        // A second rule, with only the owner's own approval: the easier one.
        (r.operations as any[]).push({ ops: ['UpdatePolicy'], principals: ['Owner'], requires: [stepUp] });
        expect(policyFacts(r).rulesChange).toEqual({ callers: ['r2C7Km0L…tMlBzVPw · privasys.id'], ownApproval: true, approvals: [] });
        (r.operations as any[]).pop();
        expect(policyFacts(r).rulesChange).toEqual({
            callers: ['r2C7Km0L…tMlBzVPw · privasys.id', 'privasys-platform-test:app:31b9:approver · privasys.id'],
            ownApproval: true,
            approvals: [{ count: 1, of: ['abababab…abababab'] }],
        });
        // A rule with no condition is the easiest of all.
        (r.operations as any[]).push({ ops: ['UpdatePolicy'], principals: [{ Manager: 0 }], requires: [] });
        expect(policyFacts(r).rulesChange).toEqual({ callers: ['privasys-platform-test:app:31b9:approver · privasys.id'], ownApproval: false, approvals: [] });
        // No person can: none.
        expect(policyFacts(rules({ operations: [{ ops: ['ExportKey'], principals: ['AnyTee'], requires: [] }] })).rulesChange).toBeNull();
    });

    it('says an act is allowed to no person when no rule names one', () => {
        const none = rules({ operations: [{ ops: ['ExportKey'], principals: ['AnyTee'], requires: [] }] });
        expect(policyFacts(none).gates).toEqual({ PromoteProfile: 'none', UpdatePolicy: 'none', DeleteKey: 'none', ExportKey: 'none' });
    });

    it('reads fewer facts from a shape it does not know, never a wrong one', () => {
        const f = policyFacts({ something: 'else' });
        expect(f.owner).toBeUndefined();
        expect(f.approvers).toEqual([]);
        expect(f.builds).toEqual([]);
    });
});

describe('what changes between two sets of rules', () => {
    it('is only the builds when a measurement is retired', () => {
        const next = clone(rules());
        (next.principals.tees as unknown[]).shift();
        const d = policyDiff(rules(), next);
        expect(d.other).toBe(false);
        expect(d.changes).toEqual([
            { kind: 'builds', added: [], removed: [{ label: expect.stringMatching(/^v0\.1\.1 /), others: [] }], kept: [{ label: expect.stringMatching(/^v0\.1\.2 /), others: [] }], lookalikes: [] },
        ]);
    });

    it('is only following updates when that is switched on', () => {
        const next = rules({ lifecycle: { ttl_seconds: 7776000, auto_migrate_to_next_attestation_profile: true } });
        expect(policyDiff(rules(), next)).toEqual({ changes: [{ kind: 'followsUpdates', before: false, after: true }], other: false });
    });

    it('shows each act that gains an approval, and nothing else', () => {
        const open = clone(rules());
        for (const r of open.operations as any[]) if (r.principals.includes('Owner')) r.requires = [];
        const d = policyDiff(open, rules());
        // The gates read approval or open; the exact conditions are in the full
        // rules, so the card does not claim that nothing else changes.
        expect(d.other).toBe(true);
        expect(d.changes.map((c) => (c.kind === 'gate' ? `${c.op}:${c.before}>${c.after}` : c.kind))).toEqual([
            'rulesChange',
            'PromoteProfile:open>approval',
            'UpdatePolicy:open>approval',
            'DeleteKey:open>approval',
            'ExportKey:open>approval',
        ]);
    });

    it('flags a condition weakened behind a gate that reads the same', () => {
        const weaker = clone(rules());
        (weaker.operations as any[])[1].requires = [{ OidcStepUp: { ...stepUp.OidcStepUp, operation_bound: false } }];
        expect(policyDiff(rules(), weaker)).toEqual({ changes: [], other: true });
    });

    it('flags a change the facts do not cover', () => {
        expect(policyDiff(rules(), rules({ lifecycle: { ttl_seconds: 60, auto_migrate_to_next_attestation_profile: false } })).other).toBe(true);
        const tee = clone(rules());
        (tee.operations as any[])[0].ops = ['ExportKey', 'Sign'];
        expect(policyDiff(rules(), tee).other).toBe(true);
    });

    describe('found on the exact values, never on labels', () => {
        const entra = (tenant: string) => ({
            iss: `https://login.microsoftonline.com/${tenant}/v2.0`, aud: 'client-1', subject_claim: 'oid', roles_claim: 'roles', jwks_uri: null, binds: false,
        });
        const atTenant = (tenant: string) => {
            const r = rules({ providers: [entra(tenant)] });
            (r.principals as any).owner = { Oidc: { issuer: '', sub: 'alice', required_roles: [], provider: 0 } };
            return r;
        };

        it('shows another tenant of the same host, with the same audience, as a change of provider and owner', () => {
            const kinds = policyDiff(atTenant('9188040d-6c67-4c5b-b112-36a304b66dad'), atTenant('attacker0-0000-0000-0000-000000000000')).changes.map((c) => c.kind);
            expect(kinds).toContain('providers');
            expect(kinds).toContain('owner');
        });

        it('shows a change whose labels read the same as before and after, each with its exact digest', () => {
            // Two tenants that agree in the first and last 8 characters of the id.
            const d = policyDiff(atTenant('9188040d-aaaa-aaaa-aaaa-aaaa12345678'), atTenant('9188040d-cccc-cccc-cccc-cccc12345678'));
            const providers = d.changes.find((c) => c.kind === 'providers') as { before: string[]; after: string[] };
            expect(providers.before[0]).toMatch(/ · #[0-9a-f]{16}$/);
            expect(providers.after[0]).toMatch(/ · #[0-9a-f]{16}$/);
            expect(providers.before[0]).not.toBe(providers.after[0]);
            expect(d.changes.map((c) => c.kind)).toContain('owner');
            // A security key whose label stays but whose key is another.
            const keyed = (pk: string) => {
                const r = rules();
                (r.principals.managers as any[]).push({ Credential: { credential_id: 'c1', public_key: pk, label: 'YubiKey' } });
                return r;
            };
            const k = policyDiff(keyed('pk-1'), keyed('pk-2')).changes.find((c) => c.kind === 'approvers') as { before: string[]; after: string[] };
            expect(k.before.at(-1)).toMatch(/^YubiKey · c1 · #[0-9a-f]{16}$/);
            expect(k.after.at(-1)).toMatch(/^YubiKey · c1 · #[0-9a-f]{16}$/);
            expect(k.before.at(-1)).not.toBe(k.after.at(-1));
        });

        it('shows an approver whose role changes only in its namespace as a change of approvers', () => {
            const role = (r: string) => {
                const p = rules();
                (p.principals.managers as any[]).push({ Oidc: { issuer: 'https://privasys.id', sub: '', required_roles: [r], provider: null } });
                return p;
            };
            const d = policyDiff(role('trusted:approver'), role('attacker:approver'));
            const c = d.changes.find((x) => x.kind === 'approvers') as { before: string[]; after: string[] };
            expect(c.before.at(-1)).toContain('trusted:approver');
            expect(c.after.at(-1)).toContain('attacker:approver');
        });
    });

    it('shows a new owner or approver', () => {
        const next = clone(rules());
        (next.principals.owner as any).Oidc.sub = 'someone-else-entirely-0000000000';
        (next.principals.managers as unknown[]).length = 0;
        const kinds = policyDiff(rules(), next).changes.map((c) => c.kind);
        // Who can change the rules changes with them.
        expect(kinds).toEqual(['owner', 'approvers', 'rulesChange']);
    });
});

describe('the same rules written two ways', () => {
    // A real key's rules as its vaults return them (every default written
    // out) and as the control plane writes its proposal (defaults left out),
    // for a retire of one of two builds.
    const { stored, typed } = require('./fixtures/policy-forms.json');
    const { normalise } = require('@/services/vault-policy-view');

    it('show only what really changes: one build removed, nothing added', () => {
        const d = policyDiff(stored, typed);
        expect(d.changes).toEqual([
            {
                kind: 'builds',
                added: [],
                removed: [{ label: expect.stringMatching(/^90227e2e0565a390 · [0-9a-f]{16}$/), others: [] }],
                kept: [{ label: expect.stringMatching(/^237a912e68476ade · [0-9a-f]{16}$/), others: [] }],
                lookalikes: [],
            },
        ]);
        // The two are written differently besides: not every byte is accounted for.
        expect(d.other).toBe(true);
    });

    it('show no change when the two say the same, but never that nothing changes', () => {
        const same = clone(stored);
        // The typed form of the very same rules: defaults dropped.
        const dropped = normalise(same);
        expect(JSON.stringify(dropped)).not.toEqual(JSON.stringify(same));
        // The bound rules differ byte for byte: the card says something else
        // changes and points at the full rules (Security, 2026-12-19).
        expect(policyDiff(same, dropped)).toEqual({ changes: [], other: true });
        expect(policyDiff(dropped, same)).toEqual({ changes: [], other: true });
        expect(policyDiff(same, clone(same))).toEqual({ changes: [], other: false });
    });

    it('name a build by the code it runs and the machine image under it', () => {
        expect(policyFacts(typed).builds).toEqual([expect.stringMatching(/^237a912e68476ade · [0-9a-f]{16}$/)]);
        // The build that stays carries one label in both forms.
        expect(policyFacts(stored).builds).toContain(policyFacts(typed).builds[0]);
    });

    it('do not pass off a build whose entry says something else as unchanged', () => {
        const next = clone(stored);
        next.principals.tees[0].Tee.acceptable_tcb_statuses = [];
        const d = policyDiff(stored, next);
        expect(d.changes).toEqual([]);
        expect(d.other).toBe(true);
    });

    it('never read a strict patch-level check and no check at all as one', () => {
        // null or absent: no check. An empty list: the strictest there is.
        const none = clone(stored);
        none.principals.tees[0].Tee.acceptable_tcb_statuses = null;
        const absent = clone(stored);
        delete absent.principals.tees[0].Tee.acceptable_tcb_statuses;
        const strict = clone(stored);
        strict.principals.tees[0].Tee.acceptable_tcb_statuses = [];
        expect(policyDiff(none, strict).other).toBe(true);
        expect(policyDiff(strict, none).other).toBe(true);
        expect(policyDiff(strict, absent).other).toBe(true);
        // null and absent are the same thing said two ways.
        // Byte for byte they differ, so never "nothing else changes".
        expect(policyDiff(none, absent)).toEqual({ changes: [], other: true });
    });

    it('keep an empty value that is not on the list as it was sent', () => {
        const a = clone(stored);
        a.lifecycle.extra = [];
        expect(policyDiff(stored, a).other).toBe(true);
        expect(normalise({ requires: [], other: [], n: null, pinned_spki_sha256_hex: null })).toEqual({ other: [], n: null });
    });

    it('take two builds for two when only their labels agree, and show the added one in full', () => {
        // Same first sixteen characters of the code digest, same machine image.
        const next = clone(stored);
        const oid = next.principals.tees[0].Tee.required_oids[0];
        oid.value = oid.value.slice(0, 16) + 'f'.repeat(oid.value.length - 16);
        expect(policyFacts(next).builds[0]).toBe(policyFacts(stored).builds[0]);
        const d = policyDiff(stored, next);
        expect(d.changes).toEqual([{
            kind: 'builds',
            added: [{ label: policyFacts(next).builds[0], others: [] }],
            removed: [{ label: policyFacts(stored).builds[0], others: [] }],
            kept: [{ label: policyFacts(next).builds[1], others: [] }],
            lookalikes: [policyFacts(next).buildFull[0]],
        }]);
        expect(policyFacts(next).buildFull[0]).toContain(oid.value);
    });

    it('show an added build that looks like one kept, in full', () => {
        const next = clone(stored);
        const copy = JSON.parse(JSON.stringify(next.principals.tees[0]));
        const oid = copy.Tee.required_oids[0];
        oid.value = oid.value.slice(0, 16) + '0'.repeat(oid.value.length - 16);
        next.principals.tees.push(copy);
        const d = policyDiff(stored, next);
        const c = d.changes.find((x) => x.kind === 'builds') as { lookalikes: string[]; removed: unknown[] };
        expect(c.removed).toEqual([]);
        expect(c.lookalikes).toEqual([expect.stringContaining(oid.value)]);
    });

    it('name a build by 16 characters of its code and of its machine image', () => {
        expect(policyFacts(stored).builds[0]).toMatch(/^[0-9a-f]{16} · [0-9a-f]{16}$/);
    });

    it('still see a default that is given a value', () => {
        const next = clone(stored);
        next.principals.tees[0].Tee.attestation_servers[0].pinned_spki_sha256_hex = 'ab'.repeat(32);
        expect(policyDiff(stored, next).other).toBe(true);
        const withAuditor = clone(stored);
        withAuditor.principals.auditors = [{ Oidc: { issuer: 'https://privasys.id', sub: 'someone' } }];
        expect(policyDiff(stored, withAuditor).other).toBe(true);
    });
});

describe('the machines a key is released to', () => {
    const A = '00112233445566778899aabbccddeeff';
    const B = 'ffeeddccbbaa99887766554433221100';
    /** The rules with each build's machines, in build order. */
    const pinned = (...lists: string[][]) => {
        const r = clone(rules());
        r.principals.tees.forEach((t: any, i: number) => {
            if (lists[i]) t.Tee.allowed_platform_ids = lists[i];
        });
        return r;
    };

    it('puts no limit on the machine when no build names any', () => {
        expect(machineLimit(policyFacts(rules()))).toEqual({ kind: 'any' });
        // As a vault writes it back: an empty list is no list.
        expect(machineLimit(policyFacts(pinned([], [])))).toEqual({ kind: 'any' });
        expect(policyDiff(rules(), pinned([], []))).toEqual({ changes: [], other: true });
    });

    it('names the machines once when every build names the same, in any order', () => {
        expect(machineLimit(policyFacts(pinned([B, A], [A, B])))).toEqual({ kind: 'only', machines: [A, B] });
    });

    it('never folds a build that names no machine into the others', () => {
        const limit = machineLimit(policyFacts(pinned([A])));
        expect(limit.kind).toBe('per-build');
        if (limit.kind !== 'per-build') return;
        expect(limit.builds.map((b) => b.machines)).toEqual([[A], []]);
    });

    it('shows pinning a key as a change of machines and nothing else', () => {
        const d = policyDiff(rules(), pinned([A], [A]));
        expect(d.changes).toEqual([{ kind: 'machines', before: { kind: 'any' }, after: { kind: 'only', machines: [A] } }]);
        expect(d.other).toBe(false);
    });

    it('shows a machine added or dropped, and no change for the same machines reordered', () => {
        expect(policyDiff(pinned([A], [A]), pinned([A, B], [A, B])).changes).toEqual([
            { kind: 'machines', before: { kind: 'only', machines: [A] }, after: { kind: 'only', machines: [A, B] } },
        ]);
        expect(policyDiff(pinned([A, B], [B, A]), pinned([B, A], [A, B]))).toEqual({ changes: [], other: true });
    });

    it('reads the vault\'s own pinned rules', () => {
        const stored = {
            version: 1,
            principals: {
                owner: { Oidc: { issuer: 'https://privasys.id', sub: 'tëst-sübject-1 é\n', required_roles: [] } },
                managers: [],
                auditors: [],
                tees: [{ Tee: { name: 'app', measurements: [{ Mrenclave: 'ab'.repeat(32) }], attestation_servers: [{ url: 'https://as.privasys.org/verify', pinned_spki_sha256_hex: null }], required_oids: [], acceptable_tcb_statuses: null, allowed_platform_ids: [A, B] } }],
            },
            operations: [],
            lifecycle: { ttl_seconds: 7776000, auto_migrate_to_next_attestation_profile: false },
        };
        expect(machineLimit(policyFacts(stored))).toEqual({ kind: 'only', machines: [A, B] });
    });
});

describe('names written with characters that are not seen', () => {
    // A name that renders as "Ada" in the old rules and in the new ones.
    const LOOKALIKES: [string, string][] = [
        ['right-to-left override', '\u202Eada\u202C'],
        ['isolates', '\u2066Ada\u2069'],
        ['first strong isolate', 'A\u2068da\u2069'],
        ['zero-width space', 'A\u200Bda'],
        ['zero-width joiner', 'Ad\u200Da'],
        ['byte order mark', '\uFEFFAda'],
        ['tag characters', 'Ada\u{E0041}'],
        ['line separator', 'Ada\u2028'],
    ];

    const withKey = (label: string, id = 'cred-attacker-000000000000') => {
        const r = rules();
        (r.principals.managers as any[]).splice(0, 1, { Credential: { credential_id: id, public_key: 'pk', label } });
        return r;
    };

    it.each(LOOKALIKES)('never shows a security key label with %s, but its marked credential id', (_, label) => {
        const a = policyFacts(withKey(label)).approverList[0];
        expect(a.kind).toBe('security-key');
        expect(a.label).toBe('⚠ cred-att…00000000');
        expect(a.label).not.toContain('Ada');
    });

    it.each(LOOKALIKES)('never shows %s in a person, a phone, a provider or a build', (_, hidden) => {
        const r = rules({
            providers: [{ iss: `https://idp.example/${hidden}`, aud: `aud${hidden}`, subject_claim: 'sub', roles_claim: 'roles', jwks_uri: null, binds: true }],
        }) as any;
        r.principals.owner = { Oidc: { issuer: `https://privasys.id`, sub: `al${hidden}ice`, required_roles: [] } };
        r.principals.managers = [
            { Oidc: { issuer: '', sub: '', required_roles: [`app:approver${hidden}`], provider: 0 } },
            { Holder: { holder_id: `h${hidden}` } },
        ];
        r.principals.tees = [{ Tee: { name: `v1${hidden}`, measurements: [{ Mrtd: 'aa' }] } }];
        r.principals.auditors = [{ Oidc: { issuer: `https://privasys.id/${hidden}`, sub: 'audit', required_roles: [] } }];
        const f = policyFacts(r);
        const shown = [f.owner!, ...f.approvers, ...f.providers, ...f.builds, ...(f.rulesChange?.callers ?? [])];
        for (const s of shown) expect(withoutHidden(s)).toBe(s);
        expect(f.owner!.startsWith('⚠ ')).toBe(true);
        expect(f.approvers.every((a) => a.startsWith('⚠ '))).toBe(true);
        expect(f.providers[0].startsWith('⚠ ')).toBe(true);
        expect(f.builds[0].startsWith('⚠ ')).toBe(true);
    });

    it('shows a lookalike that replaces a security key as a change, never as two labels that read the same', () => {
        const before = withKey('Ada', 'cred-manager-0000000000000');
        for (const [, label] of LOOKALIKES) {
            const d = policyDiff(before, withKey(label));
            const approvers = d.changes.find((c) => c.kind === 'approvers');
            expect(approvers).toBeDefined();
            if (approvers?.kind !== 'approvers') throw new Error('no approvers change');
            expect(approvers.before[0]).toBe('Ada · cred-man…00000000');
            expect(approvers.after[0]).toBe('⚠ cred-att…00000000');
        }
    });

});

function withoutHidden(s: string): string {
    return s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
}

describe('two builds of one image that differ in what they require', () => {
    const hexOf = (x: string) => Buffer.from(x, 'utf8').toString('hex');
    const WORKLOAD = { oid: '1.3.6.1.4.1.65230.4.2', value: 'c'.repeat(64) };
    const PROXY = { oid: '1.3.6.1.4.1.65230.5.3', value: hexOf(`proxy-only sha256:${'e'.repeat(64)}`) };
    const m = [{ Tdx: { mrtd: 'a'.repeat(96), rtmr1: 'b'.repeat(96), rtmr2: 'd'.repeat(96) } }];
    const tee = (oids: unknown[]) => ({ Tee: { name: 'x', measurements: m, attestation_servers: [], required_oids: oids } });
    const policy = (tees: unknown[]) => ({ version: 1, principals: { owner: 'Owner', tees }, operations: [], lifecycle: { ttl_seconds: 1 } });
    const tee2 = tee([WORKLOAD]);
    const tee3 = tee([WORKLOAD, PROXY]);

    it('takes them for two builds, and shows the one removed and the one kept with their network rules', () => {
        for (const order of [[tee2, tee3], [tee3, tee2]]) {
            const d = policyDiff(policy(order), policy([tee3]));
            expect(d.changes).toEqual([
                {
                    kind: 'builds',
                    added: [],
                    removed: [{ label: expect.any(String), network: { mode: 'open' }, others: [] }],
                    kept: [{ label: expect.any(String), network: { mode: 'proxy-only', proxy: 'e'.repeat(64) }, others: [] }],
                    lookalikes: [],
                },
            ]);
            expect(d.other).toBe(false);
        }
    });

    it('shows the network rules on every build once one names them, and on none otherwise', () => {
        const f = policyFacts(policy([tee2, tee3]));
        expect(buildViews(f.builds, f.buildReqs, f.buildReqs).map((v) => v.network?.mode)).toEqual(['open', 'proxy-only']);
        const g = policyFacts(policy([tee2]));
        expect(buildViews(g.builds, g.buildReqs, g.buildReqs)[0].network).toBeUndefined();
    });

    it('reads network rules it does not know as not recognised', () => {
        const odd = tee([WORKLOAD, { ...PROXY, value: hexOf('open') }]);
        const d = policyDiff(policy([odd, tee3]), policy([tee3]));
        const c = d.changes[0] as { removed: { network?: { mode: string } }[] };
        expect(c.removed[0].network).toEqual({ mode: 'unrecognised' });
    });

    it('names any other required field that tells two builds apart, by its OID', () => {
        const extra = tee([WORKLOAD, PROXY, { oid: '1.3.6.1.4.1.65230.9.9', value: '01' }]);
        const d = policyDiff(policy([extra, tee3]), policy([tee3]));
        expect(d.changes).toEqual([
            expect.objectContaining({
                kind: 'builds',
                removed: [expect.objectContaining({ others: ['1.3.6.1.4.1.65230.9.9'] })],
                kept: [expect.objectContaining({ others: [] })],
            }),
        ]);
        // A field every build carries the same tells nothing apart, and is not named.
        const both = tee([WORKLOAD, PROXY, { oid: '1.3.6.1.4.1.65230.9.9', value: '01' }]);
        const f = policyFacts(policy([extra, both]));
        expect(buildViews(f.builds, f.buildReqs, f.buildReqs).map((v) => v.others)).toEqual([[], []]);
    });

    it('says other details change when a build is removed and something unshown changes too', () => {
        const base = policy([tee2, tee3]);
        const rule = (ops: string[]) => ({ ops, principals: [{ Tee: 1 }], requires: [] });
        const cur = { ...base, operations: [rule(['Wrap', 'Unwrap'])] };
        // tee2 retired: the rule's reference renumbered, as it must be, and
        // its acts reordered, which no fact shows.
        const next = { ...policy([tee3]), operations: [rule(['Unwrap', 'Wrap'])] };
        const d = policyDiff(cur, next);
        expect(d.changes.map((c) => c.kind)).toEqual(['builds']);
        expect(d.other).toBe(true);
        // A changed condition outside the facts, likewise.
        const cond = { ...policy([tee3]), operations: [{ ...rule(['Wrap', 'Unwrap']), requires: [{ Fresh: 60 }] }] };
        expect(policyDiff(cur, { ...cond, operations: [{ ...cond.operations[0], principals: [{ Tee: 0 }] }] }).other).toBe(true);
    });

    it('says nothing else changes for the plain tee2 retire, its references renumbered', () => {
        const rule = (i: number) => ({ ops: ['Wrap', 'Unwrap'], principals: [{ Tee: i }], requires: [] });
        const cur = { ...policy([tee2, tee3]), operations: [rule(1), { ops: ['Sign'], principals: ['AnyTee'], requires: [] }] };
        const next = { ...policy([tee3]), operations: [rule(0), { ops: ['Sign'], principals: ['AnyTee'], requires: [] }] };
        const d = policyDiff(cur, next);
        expect(d.changes).toEqual([expect.objectContaining({ kind: 'builds', removed: [expect.anything()], kept: [expect.anything()] })]);
        expect(d.other).toBe(false);
        // A reference left pointing at the wrong build is not the same rules.
        const wrong = { ...next, operations: [rule(1), next.operations[1]] };
        expect(policyDiff(cur, wrong).other).toBe(true);
        // Nor is a reordering of the builds that stay.
        expect(policyDiff(policy([tee2, tee3, tee([WORKLOAD, PROXY, { oid: '1.2.3', value: '00' }])]), policy([tee([WORKLOAD, PROXY, { oid: '1.2.3', value: '00' }]), tee3])).other).toBe(true);
    });

    it('reads builds at their places in the raw list, so the places the proof follows are the same', () => {
        // Entries normalisation would empty or drop fields from are still one
        // build each, at their place: none reordered, dropped or added.
        const odd = [tee2, { Tee: { name: 'y', measurements: [], required_oids: [], allowed_platform_ids: [] } }, null, {}, tee3];
        const f = policyFacts(policy(odd));
        expect(f.builds).toHaveLength(odd.length);
        odd.forEach((t, i) => expect(policyFacts(policy([t])).buildIds[0]).toBe(f.buildIds[i]));
        // Removing the entry at place 2 is that removal, and nothing else.
        const next = policy(odd.filter((_, i) => i !== 2));
        const d = policyDiff(policy(odd), next);
        expect(d.changes).toEqual([expect.objectContaining({ kind: 'builds', removed: [expect.anything()], kept: Array(4).fill(expect.anything()) })]);
        expect(d.other).toBe(false);
    });

    it('shows a build listed twice and kept once as a removal', () => {
        const d = policyDiff(policy([tee3, tee3]), policy([tee3]));
        expect(d.changes).toEqual([expect.objectContaining({ kind: 'builds', removed: [expect.anything()], kept: [expect.anything()] })]);
    });

    it('never says nothing else changes when the bound rules differ', () => {
        // Each change to the rules as they are bound, byte for byte.
        const base = policy([tee2, tee3]);
        const variants: unknown[] = [
            policy([tee3]),
            policy([tee3, tee2]),
            policy([tee2, tee3, tee3]),
            policy([tee([PROXY, WORKLOAD]), tee3]),
            policy([tee([WORKLOAD, { ...PROXY, value: PROXY.value.toUpperCase() }]), tee3]),
            { ...base, lifecycle: { ttl_seconds: 2 } },
            { ...base, lifecycle: { ttl_seconds: 1, auto_migrate_to_next_attestation_profile: false } },
            { ...base, operations: [{ ops: ['Wrap'], principals: ['Owner'], requires: [] }] },
            { ...base, principals: { ...base.principals, auditors: [] } },
            { ...base, extra: null },
            normalise(base),
        ];
        for (const next of variants) {
            for (const [x, y] of [[base, next], [next, base]]) {
                const differ = canonicalPolicy(x) !== canonicalPolicy(y);
                const d = policyDiff(x, y);
                if (differ) expect(d.changes.length > 0 || d.other).toBe(true);
                // And never "nothing else" unless the listed builds are the whole difference.
                if (differ && !d.other) {
                    expect(d.changes.map((c) => c.kind)).toEqual(['builds']);
                }
            }
        }
        expect(policyDiff(base, JSON.parse(JSON.stringify(base)))).toEqual({ changes: [], other: false });
    });
});
