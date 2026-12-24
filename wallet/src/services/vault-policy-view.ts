// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What a key's rules say, as a person can read them.
 *
 * An approval that installs rules binds their digest, and the wallet checks
 * that digest before it shows anything (services/vault-approval-check). This
 * turns those rules into a few plain facts: who owns the key, who else may
 * approve, which builds can use it and on which machines, which acts need the
 * owner's approval, and whether it follows platform updates by itself.
 *
 * The facts never claim more than they cover. `uncovered` is the digest of
 * everything in the rules the facts do not speak of: when two sets of rules
 * differ there, the card says other details change and points at the full
 * rules, which are always shown below.
 *
 * Nothing here is trusted input made safe: it reads rules the wallet has
 * already tied to what it signs. A shape it does not know yields fewer facts,
 * never a wrong one.
 *
 * The same rules reach the wallet written two ways. A vault returns them with
 * every default written out (`"requires": []`, `"auditors": []`,
 * `"pinned_spki_sha256_hex": null`); a caller may leave those out. The
 * approval binds each as it was sent, and that is checked elsewhere. Here the
 * two are compared by what they say, so rules that say the same thing never
 * show as a change (they did, on the first cards: every build that stayed was
 * listed as removed and added again, 2026-11-25).
 *
 * Only the fields named below are read that way. Everywhere else an empty
 * value is kept as sent, because it can mean something: a build's
 * `acceptable_tcb_statuses` is the case that matters. Absent or null, the
 * vault checks no patch level; an empty list is the strictest check there is.
 * Reading the two as one would show a key being weakened as no change at all.
 */

import { sha256 } from '@/services/crypto';

import { EGRESS_OID, egressFactOf, type EgressFact } from './vault-egress';
import { canonicalPolicy } from './vault-identity';
import { bytesToHex as hex } from '@/utils/encoding';
import { hasHiddenChars, withoutHiddenChars } from '@/utils/hidden-chars';
import { idLabel } from '@/utils/id-label';

/** How an act on the key is gated for a person. */
export type Gate = 'approval' | 'open' | 'none';

/** The acts on a key a person can be allowed, in the order the card shows them. */
export const PERSON_OPS = ['PromoteProfile', 'UpdatePolicy', 'DeleteKey', 'ExportKey'] as const;
export type PersonOp = (typeof PERSON_OPS)[number];

/** What kind of approver a key names. */
export type ApproverKind = 'person' | 'phone' | 'security-key' | 'other';

/** One approver, as the card names it. */
export interface Approver {
    kind: ApproverKind;
    label: string;
}

/**
 * The easiest way to change the key's rules: who may ask, and what their
 * request must carry. Of all rules that let a person change the rules, the one
 * that asks for the fewest approvals.
 */
export interface RulesChange {
    /** Who may ask for the change, each as the card names them. */
    callers: string[];
    /** The caller confirms on their own device (a step-up of their sign-in). */
    ownApproval: boolean;
    /** Approvals the vault checks itself: `count` of the approvers in `of`. */
    approvals: { count: number; of: string[] }[];
}

export interface PolicyFacts {
    /** Who owns the key, e.g. "r2C7Km0L… at privasys.id". Absent when not readable. */
    owner?: string;
    /** Who else may approve (managers), each as the role or person it names. */
    approvers: string[];
    /** The same approvers, with their kind: a person, a phone, a security key. */
    approverList: Approver[];
    /**
     * The sign-in providers the key trusts, each as its host and audience.
     * Empty when it names none: then the platform's own (privasys.id).
     */
    providers: string[];
    /** The easiest way to change the rules, or null when no person can. */
    rulesChange: RulesChange | null;
    /**
     * The exact values the labels above stand for, as digests: the owner, each
     * approver and each provider. Changes are found on these, never on labels,
     * which can read the same for two different values.
     */
    exact: { owner: string; approvers: string[]; providers: string[] };
    /** The builds that can use the key, each by a short label, for display. */
    builds: string[];
    /** What each build above IS, in full: never the label, which is short. */
    buildIds: string[];
    /** Each build's full code digest and machine digest, in the order of `builds`, for a build that looks like another. */
    buildFull: string[];
    /** For each build's identity: the digest of everything its entry says but its machines. */
    buildDetails: Record<string, string>;
    /** What each build requires besides its code, in the order of `builds`. */
    buildReqs: BuildReqs[];
    /**
     * The machines each build may be released to, in the order of `builds`:
     * the identities the attestation server reports for a machine, sorted. An
     * empty list puts no limit on the machine.
     */
    machines: string[][];
    /** For each act: needs an approval, open to a person with none, or allowed to no person. */
    gates: Record<PersonOp, Gate>;
    /** Whether the key follows platform runtime updates by itself. */
    followsUpdates: boolean;
    /** For each act: the digest of the exact conditions its person rules carry. */
    conditions: Record<PersonOp, string>;
    /** Digest of everything the facts above do not cover. */
    uncovered: string;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Lists a vault writes as `[]` where a caller may leave them out, and where
 * the two mean the same: no condition, nobody, no role, no field required.
 */
const SAME_WHEN_EMPTY_LIST = new Set(['requires', 'auditors', 'managers', 'tees', 'required_roles', 'required_oids', 'allowed_platform_ids']);
/** Fields a vault writes as `null` where a caller may leave them out. */
const SAME_WHEN_NULL = new Set(['pinned_spki_sha256_hex', 'acceptable_tcb_statuses']);

/**
 * The value as what it says: the fields above are dropped when they say
 * nothing, at every depth, and an object's fields are put in one order.
 * Nothing else is touched, and lists keep their order, which carries meaning
 * (a rule names a manager by its place).
 */
export function normalise(v: unknown): unknown {
    if (Array.isArray(v)) return v.map(normalise);
    if (!isObject(v)) return v;
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) {
        const raw = v[k];
        if (raw === undefined) continue;
        if (raw === null && SAME_WHEN_NULL.has(k)) continue;
        if (Array.isArray(raw) && raw.length === 0 && SAME_WHEN_EMPTY_LIST.has(k)) continue;
        out[k] = normalise(raw);
    }
    return out;
}

const digest = (v: unknown) => hex(sha256(new TextEncoder().encode(JSON.stringify(normalise(v) ?? null))));

/** A value someone may choose or grind (an OIDC sub, a holder id, a credential id), by both ends. */
const shorten = (s: string): string => idLabel(s);

/** A digest's label: 16 hex characters, so two values are not matched on purpose. */
const short = (d: string): string => d.slice(0, 16);

/** Marks a name the card replaced because the policy wrote it with characters that are not seen. */
export const REPLACED_MARK = '⚠ ';

/**
 * A name the policy's author wrote, as the card shows it: as it is, unless it
 * holds a character that is not seen (a bidirectional control, a zero-width
 * character). Such a name can read exactly like another one, so it is never
 * shown: `instead` is, marked.
 */
function shown(label: string, instead: string): string {
    return hasHiddenChars(label) ? `${REPLACED_MARK}${instead}` : label;
}

/**
 * An issuer as the card names it: its host and, when it has one, its path.
 * Many providers share one host (Entra, Google, Okta's own servers), and the
 * path is what tells their tenants apart, so it is never dropped. A long
 * segment (a tenant id) keeps its first and last 8 characters.
 */
function issuerLabel(issuer: unknown): string {
    let url: URL;
    try {
        url = new URL(String(issuer));
    } catch {
        return String(issuer ?? '');
    }
    const path = url.pathname
        .split('/')
        .filter((x) => x !== '')
        .map((x) => idLabel(x))
        .join('/');
    const port = url.port ? `:${url.port}` : '';
    return path === '' ? `${url.hostname}${port}` : `${url.hostname}${port}/${path}`;
}

/** An audience, whole when it is short enough to read, else by both ends. */
function audienceLabel(aud: string): string {
    return aud.length <= 40 ? aud : `${aud.slice(0, 12)}…${aud.slice(-8)}`;
}

/** A provider the key names, as its issuer and audience. */
function providerLabel(p: unknown): string | undefined {
    if (!isObject(p) || typeof p.iss !== 'string' || typeof p.aud !== 'string') return undefined;
    return `${issuerLabel(p.iss)} (${audienceLabel(p.aud)})`;
}

/**
 * A principal as the card names it, or undefined when its shape is unknown.
 * A person at a provider is named with that provider's host; a person in a
 * policy with no providers, with the issuer it was written with.
 */
function principal(p: unknown, providers: unknown[]): Approver | undefined {
    if (!isObject(p)) return undefined;
    const oidc = p.Oidc;
    if (isObject(oidc)) {
        const roles = Array.isArray(oidc.required_roles) ? oidc.required_roles.filter((r) => typeof r === 'string') : [];
        const sub = typeof oidc.sub === 'string' ? oidc.sub : '';
        // A role-only principal names a set of people by their role, whole:
        // its namespace is what tells "trusted:approver" from "other:approver".
        const who = sub !== '' ? shorten(sub) : (roles as string[]).join(', ');
        if (who === '') return undefined;
        let where: string | undefined;
        if (oidc.provider === undefined || oidc.provider === null) {
            where = issuerLabel(oidc.issuer);
        } else {
            // Named with its provider's whole label: the same name at two
            // tenants of one host is two people. An index that names no
            // provider is a shape this card cannot read.
            const at = Number.isSafeInteger(oidc.provider) ? providers[oidc.provider as number] : undefined;
            where = providerLabel(at);
        }
        if (where === undefined) return undefined;
        return { kind: 'person', label: shown(`${who} · ${where}`, short(digest(p))) };
    }
    const holder = p.Holder;
    if (isObject(holder) && typeof holder.holder_id === 'string') {
        return { kind: 'phone', label: shown(shorten(holder.holder_id), short(digest(p))) };
    }
    const key = p.Credential;
    if (isObject(key) && typeof key.credential_id === 'string') {
        // Always with the start of its credential id: a label is the
        // author's word only, and two keys can carry the same one.
        const id = shown(shorten(key.credential_id), short(digest(key.credential_id)));
        if (typeof key.label !== 'string' || key.label === '') return { kind: 'security-key', label: id };
        if (hasHiddenChars(key.label)) return { kind: 'security-key', label: id.startsWith(REPLACED_MARK) ? id : `${REPLACED_MARK}${id}` };
        return { kind: 'security-key', label: `${key.label} · ${id}` };
    }
    return undefined;
}

/** A person principal as a short label, or undefined when its shape is unknown. */
function person(p: unknown, providers: unknown[] = []): string | undefined {
    return principal(p, providers)?.label;
}

/** The certificate field that carries the digest of the code a build runs. */
const WORKLOAD_OID = '1.3.6.1.4.1.65230.4.2';

/**
 * A build that can use the key: the code it runs (its workload digest, the
 * value a release is published under) and the machine image it runs on (its
 * measurements).
 *
 * `id` is what the build IS, in full, and is all that is ever compared. The
 * label shows 16 hex characters of each and is for the eye only: two builds are
 * never taken for one because their labels agree, and an added build whose
 * label reads like another's is shown in `full`. `details` is the digest of
 * everything the entry says, so an entry that keeps its code and measurements
 * but changes anything else (which patch levels it accepts, where it is
 * attested) is not passed off as unchanged.
 */
function build(tee: unknown): {
    id: string;
    label: string;
    full: string;
    details: string;
    machines: string[];
    reqs: BuildReqs;
} {
    const profile = isObject(tee) && isObject(tee.Tee) ? tee.Tee : tee;
    const p = isObject(profile) ? profile : {};
    const oids = Array.isArray(p.required_oids) ? p.required_oids : [];
    const workload = oids.find((o) => isObject(o) && o.oid === WORKLOAD_OID);
    const workloadValue = isObject(workload) && typeof workload.value === 'string' ? workload.value : '';
    const code = workloadValue.slice(0, 16);
    const measured = digest(p.measurements);
    const machine = short(measured);
    const name = typeof p.name === 'string' && p.name !== '' ? p.name : '';
    const label = shown(code !== '' ? `${code} · ${machine}` : name !== '' ? `${name} ${machine}` : machine, machine);
    // The machines are a fact of their own, so they are not in `details`.
    const listed = Array.isArray(p.allowed_platform_ids) ? p.allowed_platform_ids : [];
    const machines = [...new Set(listed.map((m) => String(m)))].sort();
    const { allowed_platform_ids: _machines, ...rest } = p;
    const full = workloadValue !== '' ? `${workloadValue} · ${measured}` : measured;
    // Every required field, exactly as written, is part of what the build IS:
    // two entries with the same code and measurements that require different
    // fields (one held to its network rules at 5.3, one not) are two builds.
    const required = oids.map((o) => JSON.stringify(normalise(o) ?? null)).sort();
    const others = oids
        .filter((o) => !(isObject(o) && (o.oid === WORKLOAD_OID || o.oid === EGRESS_OID)))
        .map((o) => ({ key: JSON.stringify(normalise(o) ?? null), oid: oidName(o) }));
    const reqs: BuildReqs = {
        network: egressFactOf(p),
        hasNetwork: oids.some((o) => isObject(o) && o.oid === EGRESS_OID),
        others,
    };
    return { id: digest([workloadValue, measured, required]), label, full: shown(full, measured), details: digest(rest), machines, reqs };
}

/** A required field's OID as the card shows it: printable ASCII, or replaced. */
function oidName(o: unknown): string {
    const oid = isObject(o) ? o.oid : undefined;
    return typeof oid === 'string' && /^[0-9.]{1,64}$/.test(oid) ? oid : `${REPLACED_MARK}${short(digest(o))}`;
}

/** What a build requires besides its code: its network rules, and any other required field. */
export interface BuildReqs {
    network: EgressFact;
    /** The build names OID 5.3 at all (one value or several). */
    hasNetwork: boolean;
    /** Required fields other than the code (4.2) and the network rules (5.3), each exactly and by OID. */
    others: { key: string; oid: string }[];
}

/** A build as the card lists it. */
export interface BuildView {
    /** Short code and machine digests, e.g. "0f3a… · 9c2b…". */
    label: string;
    /** Its network rules: shown when any build in view names them. */
    network?: EgressFact;
    /** OIDs of required fields that tell it apart from another build in view. */
    others: string[];
}

/**
 * Builds as the card lists them, each read beside all the builds in view (the
 * rules in force and the new ones, on a change). The network rules are shown
 * on every build once one names them, so a build with none says so; a required
 * field that not every build in view carries, as written, is named by its OID.
 */
export function buildViews(labels: string[], reqs: BuildReqs[], inView: BuildReqs[]): BuildView[] {
    const anyNetwork = inView.some((r) => r.hasNetwork);
    const everywhere = (key: string) => inView.every((r) => r.others.some((o) => o.key === key));
    return labels.map((label, i) => {
        const r = reqs[i];
        const others = r ? [...new Set(r.others.filter((o) => !everywhere(o.key)).map((o) => o.oid))] : [];
        return { label, network: anyNetwork && r ? r.network : undefined, others };
    });
}

/** Whether a rule's principal list names a person (the owner or a manager). */
function namesPerson(principals: unknown): boolean {
    if (!Array.isArray(principals)) return false;
    return principals.some((p) => p === 'Owner' || (isObject(p) && ('Manager' in p || 'Owner' in p)));
}

/**
 * Whether a rule asks for an approval before it lets a person act: a step-up
 * of the caller's sign-in, or approvals the vault checks itself (a holder's
 * phone, a security key, another person's provider), at least one of them.
 */
function asksApproval(requires: unknown): boolean {
    if (!Array.isArray(requires)) return false;
    return requires.some((c) => {
        if (!isObject(c)) return false;
        if ('OidcStepUp' in c) return true;
        const a = c.Approvals;
        return isObject(a) && Array.isArray(a.from) && a.from.length > 0 && Number.isSafeInteger(a.min_distinct) && (a.min_distinct as number) >= 1;
    });
}

/** The approver a rule's slot names (Owner, Manager or Auditor), or undefined. */
function slotLabel(ref: unknown, owner: string | undefined, managers: string[], auditors: string[]): string | undefined {
    if (ref === 'Owner') return owner;
    if (!isObject(ref)) return undefined;
    const at = (list: string[], i: unknown) => (Number.isSafeInteger(i) ? list[i as number] : undefined);
    if ('Manager' in ref) return at(managers, ref.Manager);
    if ('Auditor' in ref) return at(auditors, ref.Auditor);
    return undefined;
}

/**
 * The rule that changes the rules with the fewest approvals, read for people.
 * An approval counts once for the caller's own (a step-up) and once for each
 * approver an Approvals condition asks for. A condition that names a slot the
 * card cannot read keeps its count, with that slot left out of the names.
 */
function easiestRulesChange(
    operations: unknown[],
    owner: string | undefined,
    managers: string[],
    auditors: string[],
): RulesChange | null {
    let best: { cost: number; change: RulesChange } | null = null;
    for (const rule of operations) {
        if (!isObject(rule) || !Array.isArray(rule.ops) || !rule.ops.includes('UpdatePolicy') || !namesPerson(rule.principals)) continue;
        const callers = (rule.principals as unknown[])
            .map((r) => slotLabel(r, owner, managers, auditors))
            .filter((x): x is string => x !== undefined);
        const requires = Array.isArray(rule.requires) ? rule.requires : [];
        let ownApproval = false;
        const approvals: RulesChange['approvals'] = [];
        for (const c of requires) {
            if (!isObject(c)) continue;
            if ('OidcStepUp' in c) ownApproval = true;
            const a = c.Approvals;
            if (isObject(a) && Array.isArray(a.from) && Number.isSafeInteger(a.min_distinct) && (a.min_distinct as number) >= 1) {
                const of = a.from.map((r) => slotLabel(r, owner, managers, auditors)).filter((x): x is string => x !== undefined);
                approvals.push({ count: a.min_distinct as number, of });
            }
        }
        const cost = (ownApproval ? 1 : 0) + approvals.reduce((n, a) => n + a.count, 0);
        if (!best || cost < best.cost) best = { cost, change: { callers, ownApproval, approvals } };
    }
    return best ? best.change : null;
}

/**
 * Read the facts from a key's rules. Throws only on what the vault would
 * refuse too (the rules are not canonicalisable).
 */
export function policyFacts(policy: unknown): PolicyFacts {
    canonicalPolicy(policy);
    const p = policy as Record<string, unknown>;
    const principals = isObject(p.principals) ? p.principals : {};
    const managers = Array.isArray(principals.managers) ? principals.managers : [];
    const auditors = Array.isArray(principals.auditors) ? principals.auditors : [];
    const providers = Array.isArray(p.providers) ? p.providers : [];
    const tees = Array.isArray(principals.tees) ? principals.tees : [];
    const operations = Array.isArray(p.operations) ? p.operations : [];
    const lifecycle = isObject(p.lifecycle) ? p.lifecycle : {};

    const gates = {} as Record<PersonOp, Gate>;
    const conditions = {} as Record<PersonOp, string>;
    for (const op of PERSON_OPS) {
        let gate: Gate = 'none';
        const exact: unknown[] = [];
        for (const rule of operations) {
            if (!isObject(rule) || !Array.isArray(rule.ops) || !rule.ops.includes(op) || !namesPerson(rule.principals)) continue;
            exact.push([rule.principals, rule.requires ?? []]);
            // One rule that lets a person act with no approval makes the act open.
            if (!asksApproval(rule.requires)) gate = 'open';
            if (gate !== 'open') gate = 'approval';
        }
        gates[op] = gate;
        conditions[op] = digest(exact);
    }

    // Everything the facts do not speak of: the rules with the covered parts
    // taken out. The rules for people are covered by the gates and by
    // `conditions`; the rules for enclaves stay in.
    const rest = {
        ...p,
        principals: { ...principals, owner: undefined, managers: undefined, tees: undefined },
        providers: undefined,
        lifecycle: { ...lifecycle, auto_migrate_to_next_attestation_profile: undefined },
        operations: operations.filter((rule) => !(isObject(rule) && namesPerson(rule.principals))),
    };

    const builds = tees.map(build);
    const buildDetails: Record<string, string> = {};
    for (const b of builds) buildDetails[b.id] = b.details;

    const owner = person(principals.owner, providers);
    const approverList = managers.map((m): Approver => principal(m, providers) ?? { kind: 'other', label: short(digest(m)) });
    const approvers = approverList.map((a) => a.label);
    const auditorLabels = auditors.map((m) => person(m, providers) ?? short(digest(m)));
    // A person at a provider is that entry and the provider it points to: the
    // same entry pointing at another tenant is another person.
    const exactOf = (m: unknown) => {
        const oidc = isObject(m) && isObject(m.Oidc) ? m.Oidc : undefined;
        const at = oidc && Number.isSafeInteger(oidc.provider) ? providers[oidc.provider as number] : undefined;
        return digest([m ?? null, at ?? null]);
    };
    return {
        owner,
        approvers,
        approverList,
        // A provider the card cannot read is still named, by its digest: it is never left out.
        providers: providers.map((x) => {
            const label = providerLabel(x);
            return label === undefined ? short(digest(x)) : shown(label, short(digest(x)));
        }),
        rulesChange: easiestRulesChange(operations, owner, approvers, auditorLabels),
        exact: { owner: exactOf(principals.owner), approvers: managers.map(exactOf), providers: providers.map(digest) },
        builds: builds.map((b) => b.label),
        buildIds: builds.map((b) => b.id),
        buildFull: builds.map((b) => b.full),
        buildDetails,
        buildReqs: builds.map((b) => b.reqs),
        machines: builds.map((b) => b.machines),
        gates,
        conditions,
        followsUpdates: lifecycle.auto_migrate_to_next_attestation_profile === true,
        uncovered: digest(rest),
    };
}

/** One fact that differs between the rules in force and the new ones. */
export type PolicyChange =
    | { kind: 'owner'; before?: string; after?: string }
    | { kind: 'approvers'; before: string[]; after: string[] }
    | { kind: 'providers'; before: string[]; after: string[] }
    | { kind: 'rulesChange'; before: RulesChange | null; after: RulesChange | null }
    /**
     * Builds added, removed and kept, each beside the others. `lookalikes`: added builds whose label reads
     * like another build's (one kept or removed), each shown in full.
     */
    | { kind: 'builds'; added: BuildView[]; removed: BuildView[]; kept: BuildView[]; lookalikes: string[] }
    | { kind: 'machines'; before: MachineLimit; after: MachineLimit }
    | { kind: 'gate'; op: PersonOp; before: Gate; after: Gate }
    | { kind: 'followsUpdates'; before: boolean; after: boolean };

export interface PolicyDiff {
    changes: PolicyChange[];
    /** Something the facts do not cover differs too: read the full rules. */
    other: boolean;
}

const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

/** Labels as they read: two that differ only by characters that are not seen read the same. */
const sameReading = (a: string[], b: string[]) => sameList(a.map(withoutHiddenChars), b.map(withoutHiddenChars));

/**
 * Which machines the key is released to, across its builds:
 * - `any`: no build names machines, so any machine running one may have it;
 * - `only`: every build names the same machines, and only those may;
 * - `per-build`: the builds differ, each with its machines, an empty list
 *   meaning any machine. One build that names none opens the key to any
 *   machine running that build, so it is never folded into the others.
 */
export type MachineLimit =
    | { kind: 'any' }
    | { kind: 'only'; machines: string[] }
    | { kind: 'per-build'; builds: { build: string; machines: string[] }[] };

export function machineLimit(facts: Pick<PolicyFacts, 'builds' | 'machines'>): MachineLimit {
    const lists = facts.machines;
    if (lists.every((m) => m.length === 0)) return { kind: 'any' };
    if (lists.every((m) => sameList(m, lists[0]))) return { kind: 'only', machines: lists[0] };
    return { kind: 'per-build', builds: facts.builds.map((build, i) => ({ build, machines: lists[i] ?? [] })) };
}

/**
 * The machine limit as two sets of rules compare it. A build added or removed
 * is a change of builds, not of machines, unless the builds limit their
 * machines differently: then each build's machines count, by the build's
 * identity, never its label.
 */
function machinesKey(f: PolicyFacts): string {
    const limit = machineLimit(f);
    if (limit.kind !== 'per-build') return JSON.stringify(limit);
    return JSON.stringify(f.buildIds.map((id, i) => [id, f.machines[i] ?? []]).sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0)));
}

/** What changes between the rules in force and the new ones, fact by fact. */
export function policyDiff(current: unknown, next: unknown): PolicyDiff {
    const a = policyFacts(current);
    const b = policyFacts(next);
    const changes: PolicyChange[] = [];
    // Found on the exact values. When a change's labels read the same, it is
    // still shown as before and after, each label with its exact value's
    // digest, so the difference is on screen and never only "other details".
    const marked = (labels: string[], exact: string[]) => labels.map((l, i) => `${l} · #${short(exact[i] ?? '')}`);
    if (a.exact.owner !== b.exact.owner) {
        const same = sameReading([a.owner ?? ''], [b.owner ?? '']);
        changes.push({
            kind: 'owner',
            before: same && a.owner !== undefined ? marked([a.owner], [a.exact.owner])[0] : a.owner,
            after: same && b.owner !== undefined ? marked([b.owner], [b.exact.owner])[0] : b.owner,
        });
    }
    if (!sameList(a.exact.approvers, b.exact.approvers)) {
        const same = sameReading(a.approvers, b.approvers);
        changes.push({
            kind: 'approvers',
            before: same ? marked(a.approvers, a.exact.approvers) : a.approvers,
            after: same ? marked(b.approvers, b.exact.approvers) : b.approvers,
        });
    }
    if (!sameList(a.exact.providers, b.exact.providers)) {
        const same = sameReading(a.providers, b.providers);
        changes.push({
            kind: 'providers',
            before: same ? marked(a.providers, a.exact.providers) : a.providers,
            after: same ? marked(b.providers, b.exact.providers) : b.providers,
        });
    }
    if (JSON.stringify(a.rulesChange) !== JSON.stringify(b.rulesChange)) {
        changes.push({ kind: 'rulesChange', before: a.rulesChange, after: b.rulesChange });
    }
    // By identity, never by label: two builds whose labels agree are still two.
    // Matched one for one, so a build listed twice and kept once is a removal.
    // An entry kept exactly is matched first, then one kept by identity, so
    // the places listed are the places in the rules as bound, which the proof
    // below follows (two entries can share an identity and differ in bytes).
    const entriesA = rawTees(current).map((t) => canon(t));
    const entriesB = rawTees(next).map((t) => canon(t));
    const unmatched = b.buildIds.map((_, j) => j);
    const matched = new Map<number, number>();
    const pass = (same: (i: number, j: number) => boolean) =>
        a.buildIds.forEach((_, i) => {
            if (matched.has(i)) return;
            const k = unmatched.findIndex((j) => same(i, j));
            if (k >= 0) matched.set(i, unmatched.splice(k, 1)[0]);
        });
    pass((i, j) => entriesA[i] === entriesB[j]);
    pass((i, j) => a.buildIds[i] === b.buildIds[j]);
    const removedAt = a.buildIds.map((_, i) => i).filter((i) => !matched.has(i));
    const keptAt = [...matched.values()];
    const addedAt = unmatched;
    keptAt.sort((x, y) => x - y);
    const inView = [...a.buildReqs, ...b.buildReqs];
    const viewA = buildViews(a.builds, a.buildReqs, inView);
    const viewB = buildViews(b.builds, b.buildReqs, inView);
    // An added build whose label reads like another build's, kept or removed,
    // or like another added one's: shown in full.
    const others = (i: number) => [...a.builds, ...b.builds.filter((_, j) => j !== i)].map(withoutHiddenChars);
    const lookalikes = addedAt.filter((i) => others(i).includes(withoutHiddenChars(b.builds[i]))).map((i) => b.buildFull[i]);
    if (addedAt.length > 0 || removedAt.length > 0) {
        changes.push({
            kind: 'builds',
            added: addedAt.map((i) => viewB[i]),
            removed: removedAt.map((i) => viewA[i]),
            kept: keptAt.map((i) => viewB[i]),
            lookalikes,
        });
    }
    if (machinesKey(a) !== machinesKey(b)) changes.push({ kind: 'machines', before: machineLimit(a), after: machineLimit(b) });
    // A build that stays but whose entry says something else now (the patch
    // levels it accepts, where it is attested): a change the facts do not show.
    const buildChanged = a.buildIds.some((id) => b.buildIds.includes(id) && a.buildDetails[id] !== b.buildDetails[id]);
    // A gate that reads the same but whose exact conditions differ is a change
    // the facts do not show: it counts as "other".
    let conditionsOnly = false;
    for (const op of PERSON_OPS) {
        if (a.gates[op] !== b.gates[op]) changes.push({ kind: 'gate', op, before: a.gates[op], after: b.gates[op] });
        else if (a.conditions[op] !== b.conditions[op]) conditionsOnly = true;
    }
    if (a.followsUpdates !== b.followsUpdates) {
        changes.push({ kind: 'followsUpdates', before: a.followsUpdates, after: b.followsUpdates });
    }
    // "Nothing else changes" is proven, never assumed: the listed facts must
    // account for every byte of difference between the bound rules. The proof
    // covers what `uncovered` compared, exactly and with a build's references
    // followed to its entry, so a retire that renumbers them still reads as
    // the builds it removes and nothing else.
    const proven = accountedFor(current, next, changes, removedAt, addedAt);
    return { changes, other: conditionsOnly || buildChanged || !proven };
}

const canon = (v: unknown): string => canonicalPolicy({ v });

/** The builds as the rules list them, at their places: what policyFacts reads too. */
function rawTees(p: unknown): unknown[] {
    const principals = isObject(p) && isObject(p.principals) ? p.principals : {};
    return Array.isArray(principals.tees) ? principals.tees : [];
}

/** A reference to a build by its place in `principals.tees` (the vault's PrincipalRef::Tee). */
const isTeeRef = (v: unknown): v is { Tee: number } => isObject(v) && Object.keys(v).length === 1 && Number.isSafeInteger(v.Tee);

/**
 * Whether the changes listed account for every byte by which two sets of rules
 * differ (Security's conditions, 2026-12-19). Each set is projected: its
 * builds are taken out, every reference to a build by its place is replaced by
 * that build's whole entry, and the parts a listed fact shows in full (the
 * owner, the approvers, the providers, following updates; the machines of each
 * build) are left out. The projections must be equal, byte for byte, and the
 * builds must differ, entry for entry, by exactly the builds listed as removed
 * and added. Anything else, a changed rule the facts do not cover included,
 * is not accounted for, and the card says other details change.
 */
function accountedFor(current: unknown, next: unknown, changes: PolicyChange[], removedAt: number[], addedAt: number[]): boolean {
    try {
        const listed = new Set(changes.map((c) => c.kind));
        const entry = (t: unknown): string => {
            if (listed.has('machines') && isObject(t) && isObject(t.Tee)) {
                const { allowed_platform_ids: _m, ...rest } = t.Tee;
                return canon({ ...t, Tee: rest });
            }
            return canon(t);
        };
        const teesOf = rawTees;
        const project = (p: unknown, tees: string[]): string => {
            if (!isObject(p)) return canon(p);
            const out: Record<string, unknown> = { ...p };
            if (isObject(p.principals)) {
                const principals: Record<string, unknown> = { ...p.principals };
                delete principals.tees;
                if (listed.has('owner')) delete principals.owner;
                if (listed.has('approvers')) delete principals.managers;
                out.principals = principals;
            }
            if (listed.has('providers')) delete out.providers;
            if (listed.has('followsUpdates') && isObject(p.lifecycle)) {
                const lifecycle: Record<string, unknown> = { ...p.lifecycle };
                delete lifecycle.auto_migrate_to_next_attestation_profile;
                out.lifecycle = lifecycle;
            }
            const walk = (v: unknown): unknown => {
                if (isTeeRef(v)) return { TeeEntry: tees[v.Tee] ?? `missing ${v.Tee}` };
                if (Array.isArray(v)) return v.map(walk);
                if (!isObject(v)) return v;
                const o: Record<string, unknown> = {};
                for (const k of Object.keys(v)) o[k] = walk(v[k]);
                return o;
            };
            return canon(walk(out));
        };
        const ta = teesOf(current).map(entry);
        const tb = teesOf(next).map(entry);
        if (project(current, ta) !== project(next, tb)) return false;
        // What stays, entry for entry and in its order: the rules in force
        // less the builds removed must be the new rules less the builds added.
        // A reordering is a difference no fact lists.
        const less = (all: string[], out: number[]) => all.filter((_, i) => !out.includes(i));
        const keptA = less(ta, removedAt);
        const keptB = less(tb, addedAt);
        return keptA.length === keptB.length && keptA.every((x, i) => x === keptB[i]);
    } catch {
        return false;
    }
}
