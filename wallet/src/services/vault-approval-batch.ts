// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One approval for a list of vault operations: what the wallet checks before it
 * shows the list.
 *
 * The WebAuthn challenge of a batch IS a hash of the list. The identity provider
 * sends the list and the challenge separately, so nothing but this check ties
 * the rows on screen to what the passkey signs. Every value is recomputed here,
 * and anything that does not hash to the challenge is refused before the holder
 * sees a row:
 *
 *   vault_op_i = b64url(SHA-256(the entry's approval text))
 *   batch_id   = b64url(SHA-256("privasys-vault-approval-batch-v1\n" label "\n"
 *                exp "\n" count ("\n" operation " " vault_op_i)...))
 *
 * Each entry's `context` is written by whoever began the batch and is bound by
 * nothing, so it is dropped here: a verified batch cannot carry it to the screen.
 * One field survives, as a question rather than an answer: a promote's
 * version id, which the card asks the control plane about (versionIdHint).
 * This module has no native imports, so all of it runs under test.
 */

import { sha256 } from '@/services/crypto';

import { deleteAfterTarget } from './vault-binding';
import { APPROVAL_MAX_SECONDS, verifyBoundEntry } from './vault-bound-check';
import { canonicalPolicy, type VaultIdentity } from './vault-identity';
import { checkAppPolicy } from './app-approval';
import { promoteEgress, type PromoteEgress } from './vault-egress';
import { policyDiff, type BuildView } from './vault-policy-view';
import { bytesToBase64url as base64url, dashedUuid } from '@/utils/encoding';
import { hasHiddenChars } from '@/utils/hidden-chars';

const BATCH_DOMAIN = 'privasys-vault-approval-batch-v1';

export const VAULT_BATCH_MAX_ENTRIES = 32;
/** A control-plane version id: the only form of entry context the card keeps. */
const VERSION_ID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const MAX_LABEL_CHARS = 120;
const MAX_HANDLE_BYTES = 512;

/** The vault operations that may share one approval. An export, a recovery or
 *  a key's deletion releases or changes control of a key, and stays one
 *  approval each. A delete_after is the old key of a migrate or upgrade,
 *  accepted only beside its successor's promote. App policies, which the apps'
 *  enclaves check rather than a vault, are batched apart, under their own
 *  binding. A retire_tee takes access away from one older release, and is
 *  batched with the others it retires, beside update_policy_from entries
 *  that only narrow a key's rules the same way (retiringBatch). */
const BATCHABLE = new Set(['promote', 'revoke_pending', 'delete_after', 'retire_tee', 'update_policy_from']);
/** A delete_after beside its successor's promote may outlive its batch by this
 *  much at most: it waits for the migrate or upgrade to succeed. */
const DELETE_AFTER_MAX_SECONDS = 86400;

const DIGEST_HEX = /^[0-9a-f]{64}$/;
const BATCH_ID = /^[A-Za-z0-9_-]{43}$/;
const APP_ID_HEX = /^[0-9a-f]{32}$/;


export type VaultBatchRefusal =
    /** The answer is not the shape the contract describes. */
    | 'malformed'
    /** An operation that may not be batched. */
    | 'operation'
    /** The list is not in canonical order, or names an entry twice. */
    | 'order'
    /** An entry does not hash to its vault_op. */
    | 'entry'
    /** The list does not hash to the batch id. */
    | 'binding'
    /** The passkey would sign something other than this list. */
    | 'challenge';

export class VaultBatchRefused extends Error {
    constructor(readonly reason: VaultBatchRefusal) {
        super(`vault batch refused: ${reason}`);
        this.name = 'VaultBatchRefused';
    }
}

export interface VerifiedVaultBatchEntry {
    operation: 'promote' | 'app_policy' | 'revoke_pending' | 'delete_after' | 'retire_tee' | 'update_policy_from';
    /**
     * An update_policy_from in a retiring batch: how many builds it takes
     * away, and nothing else; which builds go and which stay, each with its
     * network rules, from the bound rules in force and the new ones.
     */
    narrowing?: { removed: number; removedBuilds: BuildView[]; keptBuilds: BuildView[] };
    /** A promote: the new version's network line (bound) and whether it drops a live confinement (advisory). */
    egress?: PromoteEgress;
    /** An app policy on the current text: its document, exactly as signed, which the check found to hash to what it binds. */
    document?: string;
    /** An app policy: the policy in force, relayed and bound by nothing (services/app-policy-view). */
    currentDocument?: string;
    /** An approval binding entry: when its own approval expires (a delete_after
     *  outlives the batch), and the key that replaces an old one. */
    bound?: { exp: number; successor?: string };
    handle: string;
    measurementDigest: string;
    policyVersion: number;
    vaultOp: string;
    /**
     * The app version the initiator says this promote is for. Bound by
     * nothing, so it is never shown: it is only the question the card asks the
     * control plane, which answers for the app named in the signed handle and
     * refuses a version of any other app.
     */
    versionIdHint?: string;
}

export interface VerifiedVaultBatch {
    batchId: string;
    /** Bound by the signature, but written by whoever began the batch. */
    label: string;
    exp: number;
    entries: VerifiedVaultBatchEntry[];
    /** A batch: the builds the vaults it names claim (distinct, hex). The
     *  card names them as a published release before it offers Approve. */
    builds?: string[];
    /** A batch: those vaults' billing ids (distinct), which say the platform. */
    billingIds?: string[];
    /** A batch: the member ids its entries bind (distinct, sorted), and the
     *  identities relayed for them: for a dev build, every member's quote is
     *  confirmed before it is named (services/vault-dev-check). */
    members?: string[];
    memberIdentities?: VaultIdentity[];
    options: {
        publicKey: {
            /** Always the recomputed binding, never the server's copy. */
            challenge: string;
            rpId?: string;
            allowCredentials?: Array<{ type: string; id: string }>;
        };
    };
}

const utf8 = (s: string) => new TextEncoder().encode(s);

/** The binding of the whole list: the batch id, and the WebAuthn challenge. */
export function computeVaultBatchId(
    label: string,
    exp: number,
    entries: ReadonlyArray<{ operation: string; vaultOp: string }>,
): string {
    const lines = [BATCH_DOMAIN, label, String(exp), String(entries.length)];
    for (const e of entries) lines.push(`${e.operation} ${e.vaultOp}`);
    return base64url(sha256(utf8(lines.join('\n'))));
}

/** Byte order of the UTF-8 text, which is how the identity provider sorts.
 *  JavaScript's own `<` compares UTF-16 units and disagrees above U+FFFF. */
function compareUtf8(a: string, b: string): number {
    const x = utf8(a);
    const y = utf8(b);
    const n = Math.min(x.length, y.length);
    for (let i = 0; i < n; i++) {
        if (x[i] !== y[i]) return x[i] - y[i];
    }
    return x.length - y.length;
}

const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

function validLabel(label: unknown): label is string {
    return (
        isText(label) &&
        label === label.trim() &&
        Array.from(label).length <= MAX_LABEL_CHARS &&
        // Also refuses a lone surrogate, which encodes as U+FFFD, so two
        // different strings could hash alike.
        !hasHiddenChars(label)
    );
}

function validHandle(handle: unknown): handle is string {
    return (
        isText(handle) &&
        utf8(handle).length <= MAX_HANDLE_BYTES &&
        !/\s/.test(handle) &&
        !hasHiddenChars(handle)
    );
}

/** Whether a string can be a batch id at all, before it is sent anywhere. */
export function isVaultBatchId(id: string): boolean {
    return BATCH_ID.test(id);
}

/**
 * One approval binding entry: the one check of a bound approval (verifyBoundEntry),
 * then what a batch adds. Only some operations may share an approval, every
 * entry binds a digest, and every entry expires with the batch except the old
 * key's delete, which is held until the migrate or upgrade has succeeded.
 */
function verifyBatchEntry(
    e: Record<string, unknown>,
    batchExp: number,
    identities: unknown,
): { entry: VerifiedVaultBatchEntry; builds: string[]; billingIds: string[]; members: string[] } {
    if (typeof e.operation !== 'string' || !BATCHABLE.has(e.operation)) throw new VaultBatchRefused('operation');
    const { handle, vault_op: vaultOp } = e;
    const measurement = e.measurement_digest ?? '';
    if (
        !validHandle(handle) ||
        typeof vaultOp !== 'string' ||
        typeof measurement !== 'string' ||
        !DIGEST_HEX.test(measurement) ||
        typeof e.policy_version !== 'number' ||
        typeof e.nonce !== 'string' ||
        (e.successor_handle !== undefined && e.successor_handle !== null && e.successor_handle !== '' && !validHandle(e.successor_handle))
    ) {
        throw new VaultBatchRefused('malformed');
    }
    const checked = verifyBoundEntry(vaultOp, {
        operation: e.operation,
        handle,
        measurement,
        policyVersion: e.policy_version,
        nonce: e.nonce,
        binding: e.binding,
        memberIdentities: identities,
        newPolicy: e.new_policy,
        currentPolicy: e.current_policy,
        successorHandle: e.successor_handle,
    });
    if ('refused' in checked) throw new VaultBatchRefused(checked.refused);

    if (checked.op === 'delete_after') {
        const most = checked.successor ? APPROVAL_MAX_SECONDS : DELETE_AFTER_MAX_SECONDS;
        if (checked.exp < batchExp || checked.exp > batchExp + most) throw new VaultBatchRefused('entry');
    } else if (checked.exp !== batchExp) {
        throw new VaultBatchRefused('entry');
    }
    const successor = checked.successor;
    // A change to a key's rules is batched only when it takes builds away
    // and changes nothing else.
    let narrowing: VerifiedVaultBatchEntry['narrowing'];
    if (checked.op === 'update_policy_from') {
        const removed = teesRemovedOnly(checked.currentPolicy, checked.newPolicy);
        if (removed === null) throw new VaultBatchRefused('operation');
        let builds;
        try {
            builds = policyDiff(checked.currentPolicy, checked.newPolicy).changes.find((c) => c.kind === 'builds');
        } catch {
            throw new VaultBatchRefused('operation');
        }
        // A narrowing always removes a build, so its lines are never missing.
        if (!builds || builds.kind !== 'builds' || builds.removed.length !== removed || builds.added.length !== 0) {
            throw new VaultBatchRefused('operation');
        }
        narrowing = { removed, removedBuilds: builds.removed, keptBuilds: builds.kept };
    }
    const context = (e.context ?? {}) as Record<string, unknown>;
    const hint = context.version_id;
    // A promote's network line, bound by the digest the entry binds: a relayed
    // profile that is not that one refuses the whole batch.
    let egress: PromoteEgress | undefined;
    if (e.operation === 'promote') {
        try {
            egress = promoteEgress(measurement, context.target_profile, context.current_profiles);
        } catch {
            throw new VaultBatchRefused('entry');
        }
    }
    return {
        builds: checked.builds,
        billingIds: checked.billingIds,
        members: checked.members,
        entry: {
            operation: e.operation as VerifiedVaultBatchEntry['operation'],
            handle,
            measurementDigest: measurement,
            policyVersion: e.policy_version,
            vaultOp,
            bound: { exp: checked.exp, ...(successor ? { successor } : {}) },
            ...(narrowing ? { narrowing } : {}),
            ...(egress ? { egress } : {}),
            ...(e.operation === 'promote' && typeof hint === 'string' && VERSION_ID.test(hint)
                ? { versionIdHint: hint.toLowerCase() }
                : {}),
        },
    };
}

/**
 * One app policy on the current text: the single approval's check
 * (checkAppPolicy), its document included, and the batch's expiry. Any entry
 * that fails refuses the whole batch (Security, wire formats §16.6).
 */
function verifyAppPolicyEntry(e: Record<string, unknown>, batchExp: number): VerifiedVaultBatchEntry {
    const { handle, vault_op: vaultOp, binding, document } = e;
    // In the entry's context, as privasys.id passes it on (currentDocumentContext).
    const currentDocument = ((e.context ?? {}) as Record<string, unknown>).current_document;
    if (!validHandle(handle) || typeof vaultOp !== 'string' || typeof document !== 'string' || !binding || typeof binding !== 'object') {
        throw new VaultBatchRefused('malformed');
    }
    const b = binding as { exp?: unknown; target?: unknown };
    if (b.exp !== batchExp) throw new VaultBatchRefused('entry');
    // The batch's own expiry is checked with the batch; here, that the entry
    // lives exactly as long, and is otherwise what a single approval must be.
    const checked = checkAppPolicy(vaultOp, { operation: 'app_policy', handle, binding: binding as never, document }, batchExp - 1);
    if (!checked) throw new VaultBatchRefused('entry');
    return {
        operation: 'app_policy',
        handle,
        measurementDigest: b.target as string,
        policyVersion: checked.seq,
        vaultOp,
        document: checked.document,
        // Relayed, never checked: it can only add lines (services/app-policy-view).
        ...(typeof currentDocument === 'string' ? { currentDocument } : {}),
    };
}

/**
 * Check a `batch/pending` answer against the batch id the wallet asked for.
 * Returns the list only when every value hashes to that id, and throws
 * `VaultBatchRefused` otherwise.
 */
export function verifyVaultBatch(requestedBatchId: string, answer: unknown): VerifiedVaultBatch {
    const a = (answer ?? {}) as Record<string, unknown>;
    const { label, exp, entries } = a;
    if (!isVaultBatchId(requestedBatchId) || a.batch_id !== requestedBatchId) {
        throw new VaultBatchRefused('binding');
    }
    if (!validLabel(label) || !Number.isSafeInteger(exp) || (exp as number) <= 0) {
        throw new VaultBatchRefused('malformed');
    }
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > VAULT_BATCH_MAX_ENTRIES) {
        throw new VaultBatchRefused('malformed');
    }

    // A batch is all vault operations or all app policies (wire formats
    // §16.6), every entry on the approval binding: never a mix.
    if (entries.some((e) => (e as Record<string, unknown> | null)?.binding == null)) throw new VaultBatchRefused('malformed');
    const appCount = entries.filter((e) => (e as Record<string, unknown> | null)?.operation === 'app_policy').length;
    if (appCount !== 0 && appCount !== entries.length) throw new VaultBatchRefused('malformed');
    const isAppBatch = appCount > 0;
    const builds = new Set<string>();
    const billingIds = new Set<string>();
    const members = new Set<string>();
    const successors = new Set<string>();

    const verified: VerifiedVaultBatchEntry[] = [];
    for (const raw of entries) {
        const e = (raw ?? {}) as Record<string, unknown>;
        if (isAppBatch) {
            verified.push(verifyAppPolicyEntry(e, exp as number));
            continue;
        }
        const got = verifyBatchEntry(e, exp as number, a.member_identities);
        for (const b of got.builds) builds.add(b);
        for (const b of got.billingIds) billingIds.add(b);
        for (const m of got.members) members.add(m);
        if (got.entry.operation === 'promote') {
            successors.add(deleteAfterTarget(got.entry.handle, got.entry.measurementDigest));
        }
        verified.push(got.entry);
    }

    // Never sorted here: a list out of order is refused, not repaired. Strictly
    // ascending, so the same entry cannot appear twice either.
    for (let i = 1; i < verified.length; i++) {
        const byHandle = compareUtf8(verified[i - 1].handle, verified[i].handle);
        const order = byHandle || compareUtf8(verified[i - 1].operation, verified[i].operation);
        if (order >= 0) throw new VaultBatchRefused('order');
    }

    if (!retiringBatch(verified)) throw new VaultBatchRefused('operation');

    // The old key's delete is approved only beside the promote of its successor.
    for (const v of verified) {
        if (v.operation === 'delete_after' && !v.bound?.successor && !successors.has(v.measurementDigest)) {
            throw new VaultBatchRefused('operation');
        }
    }

    const batchId = computeVaultBatchId(label, exp as number, verified);
    if (batchId !== requestedBatchId) throw new VaultBatchRefused('binding');

    const publicKey = ((a.options ?? {}) as { publicKey?: Record<string, unknown> }).publicKey;
    if (!publicKey || publicKey.challenge !== batchId) throw new VaultBatchRefused('challenge');

    return {
        batchId,
        label,
        exp: exp as number,
        entries: verified,
        ...(!isAppBatch
            ? {
                  builds: [...builds].sort(),
                  billingIds: [...billingIds].sort(),
                  members: [...members].sort(),
                  memberIdentities: Array.isArray(a.member_identities) ? (a.member_identities as VaultIdentity[]) : [],
              }
            : {}),
        options: {
            publicKey: {
                challenge: batchId,
                rpId: typeof publicKey.rpId === 'string' ? publicKey.rpId : undefined,
                allowCredentials: Array.isArray(publicKey.allowCredentials)
                    ? (publicKey.allowCredentials as Array<{ type: string; id: string }>)
                    : undefined,
            },
        },
    };
}

export type VaultBatchKeyKind = 'storage' | 'registry' | 'host' | 'session' | 'data' | 'policy' | 'derive' | 'other';

export interface VaultBatchSubject {
    kind: VaultBatchKeyKind;
    /** The app the signed handle names, as 32 lowercase hex characters. */
    appId?: string;
    /** The machine a host key belongs to. It is not an app id. */
    enclaveId?: string;
}

/**
 * What a signed handle says about itself. A handle of a shape the wallet does
 * not know names no app, and the card shows that handle in full.
 */
export function describeVaultHandle(handle: string): VaultBatchSubject {
    const policy = /^app:([^:]+):policy$/.exec(handle);
    if (policy) return APP_ID_HEX.test(policy[1]) ? { kind: 'policy', appId: policy[1] } : { kind: 'other' };

    const parts = handle.split('/');
    if (parts[0] !== 'apps.privasys.org' || !APP_ID_HEX.test(parts[1] ?? '')) return { kind: 'other' };
    const id = parts[1];
    const rest = parts.slice(2);
    if (rest[0] === 'manager' && rest[1] === 'data' && rest.length === 3) return { kind: 'host', enclaveId: id };
    if (rest[0] === 'storage-kek' && rest.length === 2) return { kind: 'storage', appId: id };
    if (rest[0] === 'registry-cred' && rest.length === 2) return { kind: 'registry', appId: id };
    if (rest[0] === 'session-encpub' && rest.length === 3) return { kind: 'session', appId: id };
    if (rest[0] === 'data' && rest.length >= 2) return { kind: 'data', appId: id };
    // The key an app's enclave creates for itself (the attribute verifier's).
    if (rest[0] === 'f5' && rest[1] === 'derive' && rest.length === 2) return { kind: 'derive', appId: id };
    return { kind: 'other' };
}

/**
 * Whether the initiator's display context names an app other than the one the
 * signed handle belongs to. The context is advisory and never names the card's
 * subject, but one that contradicts the handle is a request that misdescribes
 * itself, and is not approved.
 */
export function namesAnotherApp(s: { handle: string; app_id?: unknown }): boolean {
    if (typeof s.app_id !== 'string' || !s.app_id) return false;
    const own = describeVaultHandle(s.handle).appId;
    if (!own) return false;
    return s.app_id.replace(/-/g, '').toLowerCase() !== own;
}

/**
 * Which app's release a promote's card shows: the app the signed handle
 * belongs to (dashed id), with the version the request names. Null for any
 * other operation, a handle naming no app, or no version: the initiator's
 * app_id is never used, so no release is shown beside a key it does not
 * belong to.
 */
export function provenanceTarget(s: { operation: string; handle: string; version_id?: unknown }): { appId: string; versionId: string } | null {
    if (s.operation !== 'promote' || typeof s.version_id !== 'string' || !s.version_id) return null;
    const appId = describeVaultHandle(s.handle).appId;
    return appId ? { appId: dashedAppId(appId), versionId: s.version_id } : null;
}

/** What one subject of a batch is: a host, an app, or a handle of a shape the
 *  wallet does not know (shown in full, alone). */
export interface VaultBatchGroup {
    key: string;
    subject: 'host' | 'app' | 'other';
    /** The app id (hex) or, for a host, the enclave id. Absent for 'other'. */
    id?: string;
    entries: VerifiedVaultBatchEntry[];
    /** For an app: the version its promotes name, when they all name the same one. */
    versionIdHint?: string;
}

/**
 * The batch as the card shows it: one group per app it touches, so the holder
 * sees which apps an approval affects and what changes for each. A host's own
 * key comes first, since everything on it depends on that; then apps in the
 * order the signed list first names them; then any handle the wallet cannot
 * place. Every entry lands in exactly one group, in its signed order.
 */
export function groupVaultBatch(entries: readonly VerifiedVaultBatchEntry[]): VaultBatchGroup[] {
    const groups = new Map<string, VaultBatchGroup>();
    for (const entry of entries) {
        const s = describeVaultHandle(entry.handle);
        const [key, group]: [string, Omit<VaultBatchGroup, 'entries'>] =
            s.kind === 'host' && s.enclaveId
                ? [`host:${s.enclaveId}`, { key: `host:${s.enclaveId}`, subject: 'host', id: s.enclaveId }]
                : s.appId
                  ? [`app:${s.appId}`, { key: `app:${s.appId}`, subject: 'app', id: s.appId }]
                  : [`other:${entry.handle}`, { key: `other:${entry.handle}`, subject: 'other' }];
        const found = groups.get(key);
        if (found) found.entries.push(entry);
        else groups.set(key, { ...group, entries: [entry] });
    }
    for (const g of groups.values()) {
        const hints = new Set(g.entries.map((e) => e.versionIdHint));
        const only = hints.size === 1 ? [...hints][0] : undefined;
        if (g.subject === 'app' && only) g.versionIdHint = only;
    }
    const rank = { host: 0, app: 1, other: 2 } as const;
    return [...groups.values()]
        .map((g, i) => ({ g, i }))
        .sort((a, b) => rank[a.g.subject] - rank[b.g.subject] || a.i - b.i)
        .map(({ g }) => g);
}

/** The dashed form of an app id, as the control plane reports it. */
export function dashedAppId(hex: string): string {
    return dashedUuid(hex);
}

/**
 * Whether the whole list has been on screen. A list that fits has been read as
 * soon as it is laid out; nothing counts before the first layout.
 */
export function reachedEndOfList(m: { offsetY: number; viewportHeight: number; contentHeight: number }): boolean {
    if (m.viewportHeight <= 0 || m.contentHeight <= 0) return false;
    return m.offsetY + m.viewportHeight >= m.contentHeight - 8;
}

/** The name a batch's card registers under while it is on screen. */
export const vaultBatchRouteName = (batchId: string) => `/vault-approvals?batch_id=${batchId}`;

/**
 * A batch's retiring rule. One that takes access away does nothing else: only
 * retire_tee entries and update_policy_from entries that narrow a key's rules
 * (at least one retire_tee), all for one app, so a promote never sits among a
 * page of "removing access" lines. A rules change is never batched otherwise.
 */
export function retiringBatch(entries: readonly VerifiedVaultBatchEntry[]): boolean {
    const retires = entries.filter((e) => e.operation === 'retire_tee').length;
    const narrows = entries.filter((e) => e.operation === 'update_policy_from').length;
    if (retires === 0) return narrows === 0;
    if (retires + narrows !== entries.length) return false;
    const apps = new Set(entries.map((e) => describeVaultHandle(e.handle).appId));
    return apps.size === 1 && !apps.has(undefined);
}

/**
 * How many builds a rules change takes away, when that is all it does: the
 * new rules are the current ones with one or more entries of principals.tees
 * removed, in the same order, and every other byte the same. Null for any
 * other change, including one that removes nothing.
 */
export function teesRemovedOnly(current: unknown, next: unknown): number | null {
    try {
        if (!isPlainObject(current) || !isPlainObject(next)) return null;
        const curPrincipals = current.principals;
        const nextPrincipals = next.principals;
        if (!isPlainObject(curPrincipals) || !isPlainObject(nextPrincipals)) return null;
        const curTees = curPrincipals.tees;
        const nextTees = nextPrincipals.tees;
        if (!Array.isArray(curTees) || !Array.isArray(nextTees)) return null;
        // Each kept build, in order, is one of the current ones, exactly.
        const kept: unknown[] = [];
        let i = 0;
        for (const t of nextTees) {
            const want = canonicalOf(t);
            while (i < curTees.length && canonicalOf(curTees[i]) !== want) i++;
            if (i === curTees.length) return null;
            kept.push(curTees[i]);
            i++;
        }
        const removed = curTees.length - nextTees.length;
        if (removed < 1) return null;
        // Everything else is unchanged: the current rules with those builds
        // kept are, byte for byte, the new rules.
        const expected = { ...current, principals: { ...curPrincipals, tees: kept } };
        return canonicalPolicy(expected) === canonicalPolicy(next) ? removed : null;
    } catch {
        return null;
    }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** One value's RFC 8785 form, through the policy canonicaliser. */
function canonicalOf(v: unknown): string {
    return canonicalPolicy({ v });
}
