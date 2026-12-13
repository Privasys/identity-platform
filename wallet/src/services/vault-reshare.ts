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
const RELEASE_TAG = /^vault-v\d+\.\d+\.\d+$/;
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
 * Releases known when this wallet was built, from the mrenclave.txt published
 * with each (checked 2026-11-25, v0.46.0 to v0.57.0 on 2026-12-08). Newer ones
 * are read from GitHub. v0.45.0 is the same build as v0.44.0.
 */
const PINNED: Record<string, VaultRelease> = {
    '3bad881b7cf9623c63cb6126afc197fc36b7c75cea3707522d52461b09b9ffc2': release('vault-v0.57.0'),
    'fb9753e68f460cbfb04eefe790f78082e68c4bbfa7634c50f641f67fc83357e9': release('vault-v0.56.0'),
    '0c876663545ff4980601ace05e14fd5f9476a4264588fbebd5939194d7a59e50': release('vault-v0.55.0'),
    '273f90ce8930b20e1d657b61f208a661ef781df2ca0d9d3d665d56800e237ffe': release('vault-v0.54.0'),
    '59f60eb8d5f0d5aff9808f7a2d028d77022ff8e9ba41029ae9b8afd80a282f08': release('vault-v0.53.0'),
    '8317eeb56a83154b36a13cf84d5796ffd2418a9d341b9254e3b8efca81cff5a5': release('vault-v0.52.0'),
    '6313a1799cd5afc7d97b12572f1e21bca0b616cbd8bac6328b9c076a25abb5cb': release('vault-v0.51.0'),
    '78c108297617318db7ac644c830aac321e17370f9501481acefed033abf59990': release('vault-v0.50.0'),
    '51bce57bc6d3a50f31b747edde556cc488ace58917b6133fcccd508640526047': release('vault-v0.49.0'),
    '9d6bf8b86a2c994661bdf96cb6a3666fc126761d028812611625fb63b39a9cc2': release('vault-v0.48.0'),
    '0b0106717c6eec07cec34799c51cd92eb800f284fca877e079feab03a028f50e': release('vault-v0.47.0'),
    '3d0716e9746af05d49b48f9cb21c4c3bf99d0739a7c2d7e78edb0f90a3acf546': release('vault-v0.46.0'),
    'e23a75f11a7964b9cb073ad3c4e97e61232e5c1fe33c29e2dd9a76a40c0e8ed2': release('vault-v0.44.0'),
    '1f038cf275208d0146535ae268d6cbffe89ed39cb2dfd7e1c719d8f678b04f26': release('vault-v0.43.0'),
    '28b01b4b2de825bf19ed6a8622af95ecf61d3f759bf5ed0d8e6c8415acc6fa4b': release('vault-v0.42.0'),
    '434ca8138643088ffb8af3ac575e2ec76f6fcc65fbf6ef19c8435ff4d995c554': release('vault-v0.41.0'),
    '47c67a77fba9ac0f2092b49588abcbefb3ec4daf36637dce6f46e7d046665902': release('vault-v0.40.0'),
    '6b516eab16067c519627e6fe26b636da861ccf5722f20ea37ef6559b8925b435': release('vault-v0.39.0'),
    '9ee403a6e3c42a16c3e6e940fdbfd77086aae505580ca35b8aaa20893b24171f': release('vault-v0.38.0'),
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
    if (!r.tag_name || !RELEASE_TAG.test(r.tag_name) || r.draft) return null;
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
            if (HEX32.test(m) && typeof tag === 'string' && RELEASE_TAG.test(tag)) out[m] = releaseOf(tag, profile);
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
    if (!RELEASE_TAG.test(tag)) return null;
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
    if (profile === 'prod' && PINNED[m]) return PINNED[m];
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
