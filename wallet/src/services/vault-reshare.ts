// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Renewing a threshold vault key (vault operation "reshare"): what the owner
 * approves, checked before it is shown.
 *
 * The key's old vaults deal fresh shares to new vaults, and the public key does
 * not change. The vault binds the approval to a digest of the resharing
 * context, which names the new vaults' build (MRENCLAVE). The approval context
 * carries that digest's inputs as display data, from the same control plane the
 * check guards against, so the wallet:
 *
 *   1. recomputes the digest from those inputs and refuses the card when it is
 *      not the measurement the approval binds (a label that is not what the
 *      passkey would sign is never shown);
 *   2. names the target build as a published Enclave Vault release, read from
 *      GitHub (never from the control plane), with the releases known when this
 *      wallet was built pinned in case GitHub cannot be reached. A build that is
 *      no published release cannot be approved. A release's dev build
 *      (mrenclave.dev.txt) is looked up apart and never pinned: it is a target
 *      only for vaults shown to be on the test platform
 *      (services/vault-dev-check).
 *
 * Digest, as the vault computes it (enclave-os-vault threshold.rs
 * reshare_context): SHA-256 over
 *   "privasys-vault-frost-reshare-v1"
 *   u64be(len) handle
 *   u64be(32) group public key
 *   u64be(count) helpers, each u16be (old indices that deal, ascending)
 *   u16be new threshold
 *   u64be(count) vaults, each u64be(len) "host:port" (new, in index order)
 *   target MRENCLAVE (32 bytes)
 */

import { sha256 } from '@/services/crypto';

import { bytesToHex as hex, hexToBytes } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';
import type { VaultApprovalSummary } from './vault-approval-api';

const DOMAIN = 'privasys-vault-frost-reshare-v1';
const RELEASES_API = 'https://api.github.com/repos/Privasys/enclave-vaults/releases?per_page=30';
const HEX32 = /^[0-9a-f]{64}$/;

/** The fields of a request's summary a key renewal is checked on. */
export type ReshareSummaryFields = Pick<
    VaultApprovalSummary,
    'handle' | 'measurement' | 'target_mrenclave' | 'target_vaults' | 'threshold' | 'helpers' | 'public_key'
>;

/** A reshare whose display fields recompute to the bound measurement. */
export interface CheckedReshare {
    mrenclave: string;
    vaults: string[];
    threshold: number;
    helpers: number[];
}

/** A published Enclave Vault release. */
export interface VaultRelease {
    /** The release's version, e.g. "v0.39.0". */
    version: string;
    url: string;
    /** The release's dev build (mrenclave.dev.txt): a test-platform group. */
    dev?: true;
}

/**
 * The oldest release the wallet trusts. Every vault build before vault-v0.62.0
 * (Mini 5fb5be4) is retired from trust: none is a published release here,
 * pinned, kept from an earlier launch, or read from GitHub, for production or
 * dev builds alike.
 */
const MIN_RELEASE: readonly [number, number, number] = [0, 62, 0];

/** Whether a release tag is one the wallet trusts: vault-vX.Y.Z, at MIN_RELEASE or later. */
function trustedTag(tag: string): boolean {
    const m = /^vault-v(\d+)\.(\d+)\.(\d+)$/.exec(tag);
    if (!m) return false;
    const v = [Number(m[1]), Number(m[2]), Number(m[3])];
    for (let i = 0; i < 3; i++) {
        if (v[i] !== MIN_RELEASE[i]) return v[i] > MIN_RELEASE[i];
    }
    return true;
}

/**
 * Production builds known when this wallet was built, from the mrenclave.txt
 * published with each (checked 2026-12-13). Newer ones are read from GitHub.
 */
const PINNED: Record<string, VaultRelease> = {
    '4f9f9b50814e650ce35a431f0c87e7823acdce7988e89e9152e132c8369b1c20': release('vault-v0.62.1'),
    '88e23a77eca537e7e4aebabbe3467fe83035e6c712b281584e6b36604de13dde': release('vault-v0.62.0'),
};

function release(tag: string): VaultRelease {
    return { version: tag.slice('vault-'.length), url: `https://github.com/Privasys/enclave-vaults/releases/tag/${tag}` };
}

const utf8 = (s: string) => new TextEncoder().encode(s);

function u64(n: number): Uint8Array {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(n));
    return b;
}

function u16(n: number): Uint8Array {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, n);
    return b;
}

function withLength(bytes: Uint8Array): Uint8Array[] {
    return [u64(bytes.length), bytes];
}

function fromBase64url(s: string): Uint8Array | null {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
    const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const out: number[] = [];
    let bits = 0;
    let acc = 0;
    for (const ch of s) {
        acc = (acc << 6) | abc.indexOf(ch);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push((acc >> bits) & 0xff);
        }
    }
    return new Uint8Array(out);
}

/** The resharing-context digest, lowercase hex, as the vault computes it. */
export function reshareDigest(args: {
    handle: string;
    groupKey: Uint8Array;
    helpers: number[];
    threshold: number;
    vaults: string[];
    mrenclave: Uint8Array;
}): string {
    const parts: Uint8Array[] = [
        utf8(DOMAIN),
        ...withLength(utf8(args.handle)),
        ...withLength(args.groupKey),
        u64(args.helpers.length),
        ...args.helpers.map(u16),
        u16(args.threshold),
        u64(args.vaults.length),
        ...args.vaults.flatMap((v) => withLength(utf8(v))),
        args.mrenclave,
    ];
    const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
        all.set(p, at);
        at += p.length;
    }
    return hex(sha256(all));
}

function index(s: string): number | null {
    if (!/^\d{1,5}$/.test(s)) return null;
    const n = Number(s);
    return n >= 1 && n <= 0xffff ? n : null;
}

/**
 * Read a reshare's display fields and check them against the measurement the
 * approval binds. Null when anything is missing, malformed, or recomputes to
 * another digest: the card then offers only Decline.
 */
export function checkReshare(s: ReshareSummaryFields): CheckedReshare | null {
    const mrenclave = (s.target_mrenclave ?? '').toLowerCase();
    if (!HEX32.test(mrenclave) || !HEX32.test((s.measurement ?? '').toLowerCase())) return null;
    const groupKey = fromBase64url(s.public_key ?? '');
    if (!groupKey || groupKey.length !== 32) return null;
    const threshold = index(s.threshold ?? '');
    const helpers = (s.helpers ?? '').split(',').map(index);
    const vaults = (s.target_vaults ?? '').split(',');
    if (threshold === null || helpers.some((h) => h === null) || vaults.some((v) => v === '')) return null;
    if (threshold > vaults.length) return null;
    const digest = reshareDigest({
        handle: s.handle,
        groupKey,
        helpers: helpers as number[],
        threshold,
        vaults,
        mrenclave: hexToBytes(mrenclave),
    });
    if (digest !== s.measurement.toLowerCase()) return null;
    return { mrenclave, vaults, threshold, helpers: helpers as number[] };
}

const RELEASE_BY_TAG = 'https://api.github.com/repos/Privasys/enclave-vaults/releases/tags/';
const DOWNLOAD_PREFIX = 'https://github.com/Privasys/enclave-vaults/releases/download/';

/**
 * Which build of a release: the production one (mrenclave.txt, which accepts
 * only privasys-platform tokens) or the dev one (mrenclave.dev.txt, which
 * accepts only privasys-platform-test tokens). The audience is compiled in, so
 * each has its own MRENCLAVE. They are looked up, kept and answered apart: a
 * dev build never answers for production.
 */
type Profile = 'prod' | 'dev';

const ASSET: Record<Profile, string> = { prod: 'mrenclave.txt', dev: 'mrenclave.dev.txt' };
/** Where releases GitHub confirmed are kept, so each is looked up once. */
const STORE_KEY: Record<Profile, string> = { prod: 'privasys.vault-releases', dev: 'privasys.vault-dev-releases' };

interface GitHubRelease {
    tag_name?: string;
    draft?: boolean;
    prerelease?: boolean;
    assets?: Array<{ name?: string; browser_download_url?: string }>;
}

/**
 * The MRENCLAVE a published release states for `profile`, or null when it
 * states none (no file, a 404, or not a measurement). A draft is never
 * published; a prerelease is, for a dev build only. Throws when the file could
 * not be read (no network, throttled, a server error): that is no answer, and
 * a release left out for it would make its build look unpublished.
 */
async function mrenclaveOf(r: GitHubRelease, profile: Profile): Promise<string | null> {
    if (!r.tag_name || !trustedTag(r.tag_name) || r.draft) return null;
    if (r.prerelease && profile !== 'dev') return null;
    const name = ASSET[profile];
    const asset = r.assets?.find((a) => a.name === name)?.browser_download_url;
    // Only this release's own file, in this repository.
    if (asset !== `${DOWNLOAD_PREFIX}${r.tag_name}/${name}`) return null;
    const res = await fetch(asset);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`${r.tag_name} ${name} (${res.status})`);
    const m = (await res.text()).trim().toLowerCase();
    return HEX32.test(m) ? m : null;
}

/** What one profile's lookups know this launch. */
interface Known {
    published: Promise<Record<string, VaultRelease>> | null;
    /** When the list above was read: a build it lacks is looked for again only after REREAD_MS. */
    publishedAt: number;
    /** Releases GitHub confirmed, this launch and earlier ones (MRENCLAVE to release). */
    confirmed: Record<string, VaultRelease> | null;
}

const known: Record<Profile, Known> = {
    prod: { published: null, publishedAt: 0, confirmed: null },
    dev: { published: null, publishedAt: 0, confirmed: null },
};

/**
 * How long a read of the release list stands for a build it does not name. A
 * release published after the list was read must not look unpublished for the
 * rest of the launch, and GitHub allows few unauthenticated reads an hour.
 */
export const REREAD_MS = 60_000;

function releaseOf(tag: string, profile: Profile): VaultRelease {
    return profile === 'dev' ? { ...release(tag), dev: true } : release(tag);
}

async function loadConfirmed(profile: Profile): Promise<Record<string, VaultRelease>> {
    const k = known[profile];
    if (k.confirmed) return k.confirmed;
    const out: Record<string, VaultRelease> = {};
    try {
        const raw = await SecureStore.getItemAsync(STORE_KEY[profile]);
        const tags = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        for (const [m, tag] of Object.entries(tags)) {
            // A release retired from trust since it was kept is dropped.
            if (HEX32.test(m) && typeof tag === 'string' && trustedTag(tag)) out[m] = releaseOf(tag, profile);
        }
    } catch {
        /* nothing kept, or storage unavailable */
    }
    k.confirmed = out;
    return out;
}

async function remember(profile: Profile, found: Record<string, VaultRelease>): Promise<void> {
    const all = { ...(await loadConfirmed(profile)), ...found };
    known[profile].confirmed = all;
    const tags: Record<string, string> = {};
    for (const [m, r] of Object.entries(all)) tags[m] = `vault-${r.version}`;
    await SecureStore.setItemAsync(STORE_KEY[profile], JSON.stringify(tags)).catch(() => {});
}

/** The published releases' MRENCLAVEs for `profile`, read from GitHub, all files at once. */
async function publishedReleases(profile: Profile): Promise<Record<string, VaultRelease>> {
    const res = await fetch(RELEASES_API, { headers: { Accept: 'application/vnd.github+json' } });
    if (!res.ok) throw new Error(`GitHub releases (${res.status})`);
    const list = (await res.json()) as GitHubRelease[];
    const releases = Array.isArray(list) ? list : [];
    const stated = await Promise.all(releases.map((r) => mrenclaveOf(r, profile)));
    const out: Record<string, VaultRelease> = {};
    releases.forEach((r, i) => {
        const m = stated[i];
        // The list is newest first: a build two releases share is named by the newer.
        if (m && !out[m]) out[m] = releaseOf(r.tag_name as string, profile);
    });
    await remember(profile, out);
    return out;
}

/**
 * Check one release named as a hint: whether the release `tag` is published
 * and built as `mrenclave` for `profile`. The hint only says where to look. A
 * draft, a prerelease for production, a missing file or another build is no
 * match, and a hint that is not a release tag is never sent anywhere.
 */
async function releaseByHint(tag: string, mrenclave: string, profile: Profile): Promise<VaultRelease | null> {
    if (!trustedTag(tag)) return null;
    try {
        const res = await fetch(`${RELEASE_BY_TAG}${tag}`, { headers: { Accept: 'application/vnd.github+json' } });
        if (!res.ok) return null;
        const r = (await res.json()) as GitHubRelease;
        if (r.tag_name !== tag || (await mrenclaveOf(r, profile)) !== mrenclave) return null;
        const found = releaseOf(tag, profile);
        await remember(profile, { [mrenclave]: found });
        return found;
    } catch {
        return null;
    }
}

async function lookUp(profile: Profile, mrenclave: string, hint?: string): Promise<VaultRelease | null> {
    const m = mrenclave.toLowerCase();
    const pinned = profile === 'prod' ? PINNED[m] : undefined;
    if (pinned && trustedTag(`vault-${pinned.version}`)) return pinned;
    const kept = (await loadConfirmed(profile))[m];
    if (kept) return kept;
    if (hint) {
        const hinted = await releaseByHint(hint, m, profile);
        if (hinted) return hinted;
    }
    const k = known[profile];
    const read = () => {
        k.publishedAt = Date.now();
        const next = publishedReleases(profile).catch((e) => {
            if (k.published === next) k.published = null;
            throw e;
        });
        k.published = next;
        return next;
    };
    const found = (await (k.published ?? read()))[m];
    if (found) return found;
    // Not in the list this launch read: it may have been published since.
    if (Date.now() - k.publishedAt < REREAD_MS) return null;
    return (await read())[m] ?? null;
}

/**
 * The published Enclave Vault release whose production build is `mrenclave`,
 * or null when no release is. Throws when GitHub cannot be reached and the
 * build is not one known here, so the card can say it could not check rather
 * than "unknown".
 *
 * Known without asking: the releases pinned in this wallet, and those GitHub
 * confirmed before. `hint` is a release tag from whoever relays the request:
 * that one release is checked first, which is one lookup where the whole list
 * is many. It cannot make anything pass: the answer is GitHub's.
 */
export async function vaultReleaseFor(mrenclave: string, hint?: string): Promise<VaultRelease | null> {
    return lookUp('prod', mrenclave, hint);
}

/**
 * The published Enclave Vault release whose dev build (mrenclave.dev.txt, for
 * test-platform groups) is `mrenclave`, or null. Never pinned, kept apart from
 * production builds, and never an answer for a production group: the caller
 * decides a group is on the test platform from its members' verified quotes
 * (services/vault-dev-check). Throws as vaultReleaseFor does.
 */
export async function devVaultReleaseFor(mrenclave: string, hint?: string): Promise<VaultRelease | null> {
    return lookUp('dev', mrenclave, hint);
}

/** Forget what GitHub said this launch, so a pull to refresh reads it again. */
export function forgetPublishedReleases(): void {
    for (const k of Object.values(known)) {
        k.published = null;
        k.publishedAt = 0;
    }
}

/** Forget everything kept, on disk too (tests). */
export async function forgetVaultReleases(): Promise<void> {
    for (const [profile, k] of Object.entries(known) as Array<[Profile, Known]>) {
        k.published = null;
        k.publishedAt = 0;
        k.confirmed = null;
        await SecureStore.deleteItemAsync(STORE_KEY[profile]).catch(() => {});
    }
}
