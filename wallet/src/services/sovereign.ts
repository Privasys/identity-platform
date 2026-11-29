// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Sovereign data root (the sovereign-data framework, Phase 2).
 *
 * The wallet holds one 32-byte data root R, generated on first use and
 * kept in secure storage. Per-app data keys derive from it:
 *
 *   W = HKDF-SHA256(R, info = "privasys-sovereign/w/v1" || 0x00 ||
 *                             pairwise_sub || 0x00 || app_id_hex)
 *
 * so apps stay pairwise-unlinkable and nothing per-app needs storing.
 * W is released ONLY to an app whose enclave attestation verified
 * (status === 'verified'); there is deliberately no override path.
 *
 * R also derives the key to every holder folder (services/holder-folder.ts).
 * Those folders hold the holder's files in an app's own storage, and a lost
 * key is a folder nobody can open, so losing or replacing R without restoring
 * it from the backup now costs files as well as per-app keys.
 *
 * Backup: R (and the pairwise seed, whose promised backup this file is
 * the first real implementation of) are wrapped under material derived
 * from the 24-word recovery phrase and stored IdP-side as one opaque
 * blob. The KEK derives from the phrase's decoded ENTROPY, not its
 * string form, so it is invariant to the whitespace/case differences
 * the normaliser forgives. Envelope:
 *
 *   blob = base64url( 0x01 || salt(16) || nonce(24) || ct )
 *   kek  = HKDF-SHA256( bip39_entropy(phrase), salt,
 *                       info = "privasys-sovereign/backup/v1" )
 *   ct   = XChaCha20-Poly1305(kek, nonce,
 *                             AAD = "privasys-sovereign-backup")
 *            .encrypt(utf8(JSON{v, data_root, pairwise_seed}))
 *
 * The IdP never sees plaintext: it stores ciphertext keyed to material
 * it does not hold (it keeps only sha256(phrase), which cannot yield
 * the HKDF input). Wrapping always uses the exact server-returned
 * phrase string, never a user transcription, so a mistyped note cannot
 * corrupt the blob. Re-wrap happens at every ceremony where the wallet
 * momentarily holds the phrase: first registration, regeneration, and
 * recovery (the entered phrase unwraps the old blob; the user is then
 * prompted to generate a new phrase, which re-wraps).
 *
 * When this phone holds a holder record (services/holder), the backup also
 * carries the record's holder_id, so a recovery with the phrase knows which
 * record to look for. A wallet without a record writes the payload without it.
 */

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import * as Crypto from 'expo-crypto';
import * as SecureStore from '@/utils/storage';
import { bytesToBase64url, base64urlToBytes } from '@/utils/encoding';
import { generateMnemonic, mnemonicToEntropy, normaliseMnemonic, phraseHashHex } from '@/services/bip39';
import { regenerateRecoveryPhrase, registerPhraseHash } from '@/services/recovery-api';
import { getSovereignBackup, putSovereignBackup } from '@/services/sovereign-api';
import { holderIdOnPhone } from '@/services/holder-store';

const ROOT_KEY = 'privasys.sovereign-root';
const W_INFO = 'privasys-sovereign/w/v1';
const BACKUP_INFO = 'privasys-sovereign/backup/v1';
const BACKUP_AAD = 'privasys-sovereign-backup';
const BLOB_VERSION = 0x01;

const utf8 = (s: string) => new TextEncoder().encode(s);

let cachedRoot: Uint8Array | null = null;
let inflight: Promise<Uint8Array> | null = null;

/** Load (or create on first use) the 32-byte sovereign data root. */
export async function ensureDataRoot(): Promise<Uint8Array> {
    if (cachedRoot) return cachedRoot;
    if (inflight) return inflight;
    inflight = (async () => {
        const stored = await SecureStore.getItemAsync(ROOT_KEY);
        if (stored) {
            cachedRoot = base64urlToBytes(stored);
            return cachedRoot;
        }
        const root = new Uint8Array(await Crypto.getRandomBytesAsync(32));
        await SecureStore.setItemAsync(ROOT_KEY, bytesToBase64url(root));
        cachedRoot = root;
        return root;
    })();
    try {
        return await inflight;
    } finally {
        inflight = null;
    }
}

/** The stored root, or null if none exists yet (never generates). */
export async function peekDataRoot(): Promise<Uint8Array | null> {
    if (cachedRoot) return cachedRoot;
    const stored = await SecureStore.getItemAsync(ROOT_KEY);
    if (!stored) return null;
    cachedRoot = base64urlToBytes(stored);
    return cachedRoot;
}

/**
 * Install a recovered root (the account-recovery restore path). Refuses
 * to overwrite an existing DIFFERENT root: two roots means two disjoint
 * key families, and silently replacing one would orphan every W derived
 * from the other — surface that condition instead of picking a side.
 */
export async function installDataRoot(root: Uint8Array): Promise<void> {
    const existing = await peekDataRoot();
    if (existing && bytesToBase64url(existing) !== bytesToBase64url(root)) {
        throw new Error(
            'sovereign: a different data root already exists on this device; refusing to overwrite'
        );
    }
    await SecureStore.setItemAsync(ROOT_KEY, bytesToBase64url(root));
    cachedRoot = root;
}

/** Pure derivation of a per-app key W. Deterministic; 32 bytes. */
export function deriveW(root: Uint8Array, pairwiseSub: string, appIdHex: string): Uint8Array {
    const label = utf8(W_INFO);
    const sub = utf8(pairwiseSub);
    const app = utf8(appIdHex.toLowerCase());
    const info = new Uint8Array(label.length + 1 + sub.length + 1 + app.length);
    info.set(label, 0);
    info[label.length] = 0x00;
    info.set(sub, label.length + 1);
    info[label.length + 1 + sub.length] = 0x00;
    info.set(app, label.length + 2 + sub.length);
    return hkdf(sha256, root, undefined, info, 32);
}

/**
 * Release the per-app key W for an ATTESTED app. The outcome must come
 * from attestEnclave and be 'verified' — 'unreachable' (no AS token) is
 * NOT acceptable here and there is no user-override path: this key
 * unlocks the user's data, so the gate fails closed like the KYC and
 * Drive flows do.
 */
export async function sovereignKeyForAttestedApp(
    outcome: { status: string },
    pairwiseSub: string,
    appIdHex: string
): Promise<Uint8Array> {
    if (outcome.status !== 'verified') {
        throw new Error(
            `sovereign: refusing to release the data key; app attestation is '${outcome.status}', not 'verified'`
        );
    }
    if (!appIdHex) {
        throw new Error('sovereign: attested app has no app id (OID 4.1); refusing');
    }
    const root = await ensureDataRoot();
    return deriveW(root, pairwiseSub, appIdHex);
}

/** What the backup envelope protects. */
export interface SovereignBackupPayload {
    dataRootB64: string;
    pairwiseSeedHex: string | null;
    /** The holder record this wallet holds, when it holds one. */
    holderId?: string | null;
}

const HOLDER_ID = /^[0-9a-f]{64}$/;

/** Wrap the payload under phrase-derived material. Throws on an invalid phrase. */
export function wrapSovereignBackup(phrase: string, payload: SovereignBackupPayload): string {
    const entropy = mnemonicToEntropy(normaliseMnemonic(phrase));
    if (!entropy) {
        throw new Error('sovereign: recovery phrase failed BIP39 validation; refusing to wrap');
    }
    const salt = new Uint8Array(Crypto.getRandomBytes(16));
    const nonce = new Uint8Array(Crypto.getRandomBytes(24));
    const kek = hkdf(sha256, entropy, salt, utf8(BACKUP_INFO), 32);
    const pt = utf8(
        JSON.stringify({
            v: 1,
            data_root: payload.dataRootB64,
            pairwise_seed: payload.pairwiseSeedHex,
            ...(payload.holderId ? { holder_id: payload.holderId } : {}),
        })
    );
    const ct = xchacha20poly1305(kek, nonce, utf8(BACKUP_AAD)).encrypt(pt);
    const blob = new Uint8Array(1 + salt.length + nonce.length + ct.length);
    blob[0] = BLOB_VERSION;
    blob.set(salt, 1);
    blob.set(nonce, 17);
    blob.set(ct, 41);
    return bytesToBase64url(blob);
}

/** Unwrap a backup blob. Returns null on a wrong phrase or tampered blob. */
export function unwrapSovereignBackup(phrase: string, blobB64: string): SovereignBackupPayload | null {
    try {
        const entropy = mnemonicToEntropy(normaliseMnemonic(phrase));
        if (!entropy) return null;
        const raw = base64urlToBytes(blobB64);
        if (raw.length < 1 + 16 + 24 + 16 || raw[0] !== BLOB_VERSION) return null;
        const salt = raw.slice(1, 17);
        const nonce = raw.slice(17, 41);
        const ct = raw.slice(41);
        const kek = hkdf(sha256, entropy, salt, utf8(BACKUP_INFO), 32);
        const pt = xchacha20poly1305(kek, nonce, utf8(BACKUP_AAD)).decrypt(ct);
        const parsed = JSON.parse(new TextDecoder().decode(pt)) as {
            v: number;
            data_root: string;
            pairwise_seed: string | null;
            holder_id?: unknown;
        };
        if (parsed.v !== 1 || !parsed.data_root) return null;
        const holderId = typeof parsed.holder_id === 'string' && HOLDER_ID.test(parsed.holder_id) ? parsed.holder_id : null;
        return { dataRootB64: parsed.data_root, pairwiseSeedHex: parsed.pairwise_seed ?? null, ...(holderId ? { holderId } : {}) };
    } catch {
        return null;
    }
}

/**
 * Wrap the wallet's root secrets under the given phrase and store the
 * blob IdP-side. Called from every ceremony that holds the phrase.
 * Throws on failure so callers can surface it — a silently missing
 * backup defeats the whole point.
 */
export async function backupSovereignSecrets(
    phrase: string,
    pairwiseSeedHex: string | null,
    walletSessionToken: string
): Promise<void> {
    const root = await ensureDataRoot();
    const blob = wrapSovereignBackup(phrase, {
        dataRootB64: bytesToBase64url(root),
        pairwiseSeedHex,
        holderId: await holderIdOnPhone(),
    });
    await putSovereignBackup(walletSessionToken, blob);
}

/**
 * A step the phrase ceremony runs with the new phrase: it prepares what the
 * new phrase needs (a holder record statement naming its root) and returns
 * what to do once the phrase is live. When it throws, the ceremony stops and
 * nothing is registered.
 */
export type PhraseStep = (phrase: string) => Promise<() => Promise<void>>;

/** The phrase step threw before anything was registered. */
class PhraseStepFailed extends Error {
    constructor(readonly reason: unknown) {
        super(reason instanceof Error ? reason.message : String(reason));
    }
}

/** What a ceremony returns: the phrase to show, and the errors to surface once it is shown. */
export interface PhraseCeremony {
    phrase: string;
    backupError?: string;
    /** The step's work once the phrase was live failed. */
    stepError?: string;
}

async function finishStep(commit: () => Promise<void>): Promise<string | undefined> {
    try {
        await commit();
        return undefined;
    } catch (e: any) {
        return e?.message ?? String(e);
    }
}

/**
 * Mint a recovery phrase CLIENT-SIDE, register only its hash with the
 * IdP, and store the sovereign backup wrapped under it — the plaintext
 * phrase never leaves the device. Throws if the hash registration fails
 * (an IdP that predates client-side generation; the caller falls back
 * to the legacy server-minted phrase). A backup failure AFTER the hash
 * registered does NOT throw: the phrase is live server-side at that
 * point and must still be shown to the user, so the error is returned
 * for the caller to surface. A `step` runs before the hash is registered,
 * and its work is finished before the backup is wrapped.
 */
export async function mintPhraseWithBackup(
    walletSessionToken: string,
    pairwiseSeedHex: string | null,
    step?: PhraseStep
): Promise<PhraseCeremony> {
    const words = await generateMnemonic();
    const phrase = words.join(' ');
    let commit: (() => Promise<void>) | null = null;
    if (step) {
        try {
            commit = await step(phrase);
        } catch (e) {
            throw new PhraseStepFailed(e);
        }
    }
    await registerPhraseHash(walletSessionToken, phraseHashHex(words));
    const stepError = commit ? await finishStep(commit) : undefined;
    const errors = stepError ? { stepError } : {};
    try {
        await backupSovereignSecrets(phrase, pairwiseSeedHex, walletSessionToken);
        return { phrase, ...errors };
    } catch (e: any) {
        return { phrase, backupError: e?.message ?? String(e), ...errors };
    }
}

/**
 * Mint a phrase client-side and register only its hash, WITHOUT touching the
 * backup. For a recovery that found no backup it could open: writing one then
 * would wrap this phone's fresh data root and replace the stored backup of the
 * real one, which is the only copy.
 */
export async function mintPhraseOnly(walletSessionToken: string): Promise<string> {
    const words = await generateMnemonic();
    await registerPhraseHash(walletSessionToken, phraseHashHex(words));
    return words.join(' ');
}

/**
 * The one phrase ceremony every screen shares: mint client-side and
 * register only the hash; against an IdP that predates client-side
 * generation, fall back to a server-minted phrase (the one the
 * registration just returned when given, else a regeneration) — and in
 * every branch store the sovereign backup under whichever phrase the
 * user will be shown. Returns the phrase plus a backup error to surface
 * (never thrown once a phrase is live server-side: it must be shown).
 *
 * A `step` (services/holder) runs with the new phrase. On the client-side
 * path it runs before anything is registered, and an error from it stops the
 * ceremony with nothing changed. A server-minted phrase is live before the
 * wallet sees it, so there the step runs again for that phrase, after, and
 * its error is returned as `stepError` for the caller to surface; what it
 * prepared for the client-side phrase that was never registered is dropped.
 */
export async function establishPhraseWithBackup(
    sessionToken: string,
    serverMintedPhrase: string | null,
    pairwiseSeedHex: string | null,
    step?: PhraseStep
): Promise<PhraseCeremony> {
    try {
        return await mintPhraseWithBackup(sessionToken, pairwiseSeedHex, step);
    } catch (e) {
        if (e instanceof PhraseStepFailed) throw e.reason;
        let phrase = serverMintedPhrase;
        if (!phrase) {
            const res = await regenerateRecoveryPhrase(sessionToken);
            phrase = res.phrase;
        }
        const live = phrase;
        const stepError = step ? await finishStep(async () => (await step(live))()) : undefined;
        const errors = stepError ? { stepError } : {};
        try {
            await backupSovereignSecrets(phrase, pairwiseSeedHex, sessionToken);
            return { phrase, ...errors };
        } catch (be: any) {
            return { phrase, backupError: be?.message ?? String(be), ...errors };
        }
    }
}

/**
 * Fetch and unwrap the backup after account recovery. Returns the
 * recovered pairwise seed (and the holder_id, when the wallet held a
 * holder record) for the caller to apply to the profile store
 * (this service stays store-free), or null when no blob exists (a
 * pre-framework account) or the phrase does not open it.
 */
export async function restoreSovereignSecrets(
    phrase: string,
    walletSessionToken: string
): Promise<{ pairwiseSeedHex: string | null; holderId: string | null } | null> {
    const blob = await getSovereignBackup(walletSessionToken);
    if (!blob) return null;
    const payload = unwrapSovereignBackup(phrase, blob);
    if (!payload) {
        console.warn('[sovereign] backup blob present but could not be opened with the entered phrase');
        return null;
    }
    await installDataRoot(base64urlToBytes(payload.dataRootB64));
    return { pairwiseSeedHex: payload.pairwiseSeedHex, holderId: payload.holderId ?? null };
}

// ── Recovered pairwise-seed hand-off ────────────────────────────────
//
// The pairwise seed is device-global, so a recovered seed can only be
// applied where no profile exists yet (a fresh recovery device). The
// recovery screen stashes it here; both profile-creation paths (first-run
// setup and the connect auto-create) prefer it over minting a fresh one,
// which is what makes pairwise identities survive device loss. On a
// device that already has a profile with a DIFFERENT seed, overwriting
// would silently rotate every derived sub for every account on the
// device — so the stash is left untouched and the caller warns instead.

const RECOVERED_SEED_KEY = 'privasys.sovereign.recovered-seed';

/** Stash a recovered pairwise seed for the next profile creation. */
export async function stashRecoveredPairwiseSeed(seedHex: string): Promise<void> {
    await SecureStore.setItemAsync(RECOVERED_SEED_KEY, seedHex);
}

/** Take (and clear) a stashed recovered pairwise seed, if any. */
/**
 * Is a recovered seed waiting to be adopted by a profile?
 *
 * Peeks without consuming, so the first-run screen can tell that a recovery
 * completed and the only step left is creating the local profile. Without it
 * that screen greets someone who has just recovered with "set up your wallet",
 * which reads as the recovery having failed.
 */
export async function hasRecoveredPairwiseSeed(): Promise<boolean> {
    return !!(await SecureStore.getItemAsync(RECOVERED_SEED_KEY));
}

export async function takeRecoveredPairwiseSeed(): Promise<string | null> {
    const seed = await SecureStore.getItemAsync(RECOVERED_SEED_KEY);
    if (seed) await SecureStore.deleteItemAsync(RECOVERED_SEED_KEY);
    return seed || null;
}

/**
 * Erase all sovereign state on this device: the data root and any stashed
 * recovered seed. Part of "Clear All Data" — a device wipe that left the
 * root behind would silently reuse the old key family for the next
 * identity created on the device.
 */
export async function clearSovereignLocalState(): Promise<void> {
    await SecureStore.deleteItemAsync(ROOT_KEY);
    await SecureStore.deleteItemAsync(RECOVERED_SEED_KEY);
    cachedRoot = null;
}

/** Test hook: drop the in-memory root cache. */
export function __clearRootCacheForTests(): void {
    cachedRoot = null;
}
