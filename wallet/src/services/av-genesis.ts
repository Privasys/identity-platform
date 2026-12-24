// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The attribute verifier's genesis: the first creation of its vault keys on a
 * vault group, approved by its owner on an approval card (op av_genesis).
 *
 * The binding is the vault cards' own: its target is hex SHA-256 of
 * "privasys-av-genesis/v1\n" and the RFC 8785 form of the genesis object,
 * which privasys.id relays beside it. Nothing in that object is shown unless
 * it is bound, and nothing bound disagrees with the binding: the app is one
 * of the two attribute verifiers this wallet knows, the vaults are the
 * binding's, their build is the identities', and the genesis lives at least
 * as long as the approval.
 *
 * The verifier's image is a published release of its repository, a release
 * on production and a -dev prerelease on the test platform, named by its
 * workload image digest in the release notes. No release, no approval.
 */

import { sha256 } from './crypto';
import { canonicalPolicy } from './vault-identity';
import type { BoundApproval } from './vault-bound-check';
import type { BindingFields } from './vault-approval-check';
import { bytesToHex } from '@/utils/encoding';

export const AV_GENESIS_OP = 'av_genesis';

/** The attribute verifier's app id on each platform: the only apps a genesis card is shown for. */
export const AV_APP_IDS = {
    production: '01972fc6-2343-4aac-bec9-de1ba7699ba5',
    test: '304e0fe6-2f80-473a-a8c7-68916de8db65',
} as const;

export type AvPlatform = keyof typeof AV_APP_IDS;

export interface AvGenesisMember {
    member_id: string;
    /** host:port */
    endpoint: string;
}

/** The genesis object, as bound. */
export interface AvGenesis {
    app_id: string;
    image_digest: string;
    constellation_id: string;
    mrenclave: string;
    n: number;
    members: AvGenesisMember[];
    handles: string[];
    nonce: string;
    exp: number;
}

const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NONCE = /^[A-Za-z0-9_-]{43}$/;
const ENDPOINT = /^[A-Za-z0-9.-]+:\d{1,5}$/;
const PRINTABLE = /^[\x21-\x7e]+$/;
const FIELDS = ['app_id', 'constellation_id', 'exp', 'handles', 'image_digest', 'members', 'mrenclave', 'n', 'nonce'];

const sorted = (xs: readonly string[]) => xs.every((x, i) => i === 0 || xs[i - 1] < x);

/** The genesis object, read strictly: exactly its fields, in the shapes agreed. Null otherwise. */
export function readGenesis(v: unknown): AvGenesis | null {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
    const g = v as Record<string, unknown>;
    if (Object.keys(g).sort().join(',') !== FIELDS.join(',')) return null;
    if (typeof g.app_id !== 'string' || !UUID.test(g.app_id)) return null;
    if (typeof g.image_digest !== 'string' || !HEX64.test(g.image_digest)) return null;
    if (typeof g.mrenclave !== 'string' || !HEX64.test(g.mrenclave)) return null;
    if (typeof g.constellation_id !== 'string' || !PRINTABLE.test(g.constellation_id)) return null;
    if (typeof g.nonce !== 'string' || !NONCE.test(g.nonce)) return null;
    if (!Number.isSafeInteger(g.exp) || (g.exp as number) <= 0) return null;
    if (!Array.isArray(g.members) || g.members.length === 0) return null;
    const members: AvGenesisMember[] = [];
    for (const m of g.members) {
        if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
        const r = m as Record<string, unknown>;
        if (Object.keys(r).sort().join(',') !== 'endpoint,member_id') return null;
        if (typeof r.member_id !== 'string' || !HEX64.test(r.member_id)) return null;
        if (typeof r.endpoint !== 'string' || !ENDPOINT.test(r.endpoint)) return null;
        members.push({ member_id: r.member_id, endpoint: r.endpoint });
    }
    const ids = members.map((m) => m.member_id);
    if (!sorted(ids) || new Set(ids).size !== ids.length) return null;
    if (!Number.isSafeInteger(g.n) || g.n !== members.length) return null;
    if (!Array.isArray(g.handles) || g.handles.length === 0) return null;
    if (!g.handles.every((h) => typeof h === 'string' && PRINTABLE.test(h))) return null;
    const handles = g.handles as string[];
    if (!sorted(handles) || new Set(handles).size !== handles.length) return null;
    return {
        app_id: g.app_id,
        image_digest: g.image_digest,
        constellation_id: g.constellation_id,
        mrenclave: g.mrenclave,
        n: g.n as number,
        members,
        handles,
        nonce: g.nonce,
        exp: g.exp as number,
    };
}

/** The binding's target for a genesis: hex SHA-256("privasys-av-genesis/v1\n" + JCS(genesis)). */
export function avGenesisTarget(genesis: AvGenesis): string {
    return bytesToHex(sha256(new TextEncoder().encode(`privasys-av-genesis/v1\n${canonicalPolicy(genesis)}`)));
}

/** Which attribute verifier an app id is, or null for any other app. */
export function avPlatformOf(appId: string): AvPlatform | null {
    if (appId === AV_APP_IDS.production) return 'production';
    if (appId === AV_APP_IDS.test) return 'test';
    return null;
}

/**
 * A genesis checked against its already-checked binding: bound by target, for
 * one of the two attribute verifiers, on exactly the binding's vaults and
 * their build, at policy version 0, and living at least as long as the
 * approval. Null on anything else.
 */
export function checkAvGenesis(
    checked: BoundApproval,
    binding: Pick<BindingFields, 'handle' | 'target' | 'policy_version' | 'exp'>,
    raw: unknown,
): { genesis: AvGenesis; platform: AvPlatform } | null {
    if (checked.op !== AV_GENESIS_OP) return null;
    const genesis = readGenesis(raw);
    if (!genesis) return null;
    let target: string;
    try {
        target = avGenesisTarget(genesis);
    } catch {
        return null;
    }
    if (binding.target !== target) return null;
    if (binding.handle !== genesis.app_id) return null;
    const platform = avPlatformOf(genesis.app_id);
    if (!platform) return null;
    if (binding.policy_version !== 0) return null;
    const ids = genesis.members.map((m) => m.member_id);
    if (ids.length !== checked.members.length || ids.some((id, i) => id !== checked.members[i])) return null;
    if (checked.builds.length !== 1 || checked.builds[0] !== genesis.mrenclave) return null;
    if (genesis.exp < binding.exp) return null;
    return { genesis, platform };
}

const AV_RELEASES = 'https://api.github.com/repos/Privasys/container-app-attribute-verifier/releases?per_page=30';
const DIGEST_ROW = /\|\s*\*\*Workload image digest\*\*\s*\|\s*`sha256:([0-9a-f]{64})`\s*\|/;

export interface AvRelease {
    tag: string;
    url: string;
}

interface GitHubRelease {
    tag_name?: unknown;
    html_url?: unknown;
    draft?: unknown;
    prerelease?: unknown;
    body?: unknown;
}

/**
 * The published attribute verifier release whose image is `digest`: a full
 * release for production, a -dev prerelease for the test platform. Null when
 * none is; throws when GitHub could not be asked.
 */
export async function avReleaseFor(digest: string, platform: AvPlatform): Promise<AvRelease | null> {
    const res = await fetch(AV_RELEASES, { headers: { Accept: 'application/vnd.github+json' } });
    if (!res.ok) throw new Error(`the attribute verifier's releases (${res.status})`);
    const list = (await res.json()) as unknown;
    if (!Array.isArray(list)) throw new Error("the attribute verifier's releases (not a list)");
    for (const r of list as GitHubRelease[]) {
        if (r.draft === true || typeof r.tag_name !== 'string' || typeof r.body !== 'string') continue;
        const dev = r.prerelease === true && r.tag_name.endsWith('-dev');
        const full = r.prerelease === false && !r.tag_name.includes('-');
        if (platform === 'production' ? !full : !dev) continue;
        if (DIGEST_ROW.exec(r.body)?.[1] !== digest) continue;
        return {
            tag: r.tag_name,
            url: `https://github.com/Privasys/container-app-attribute-verifier/releases/tag/${encodeURIComponent(r.tag_name)}`,
        };
    }
    return null;
}
