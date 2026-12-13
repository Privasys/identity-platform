// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The credential store (verifier credentials, F5): one encrypted file per
 * credential and an encrypted index, under the app's cache directory, which
 * neither the device sync nor the profile backup reads, and which no platform
 * backup takes.
 *
 * Every file is sealed with AES-256-GCM under the store key, by its alias in
 * the library: the key itself lives in the platform's key store and reaches
 * the library through the native glue only (CredentialStoreKey), never
 * JavaScript. Each file is bound to its own id as associated data
 * ("privasys-credential-store/v1" NUL id), so a file renamed or copied over
 * another does not open as it.
 *
 * What a failure means:
 * - the key is not available now (the phone is locked): touch nothing, and
 *   try again later (StoreCryptoError "key_unavailable" reaches the caller);
 * - a file does not open under the loaded key: it is not the store's, and is
 *   deleted with its index entry;
 * - the key is permanently gone ("reset" from the glue): every file is
 *   dropped, and the caller deregisters and revokes the holder keys before
 *   any new registration.
 *
 * Writes are serialised, the index is written to a temporary file and then
 * moved over the old one, and files the index does not name are swept.
 * Caps: at most 3 credentials waiting in the pool per source check, and 400
 * in all. A credential an app is bound to is never dropped to make room: the
 * write is refused instead (StoreFull).
 */

import { Directory, File, Paths } from 'expo-file-system';

import { bytesToHex, hexToBytes } from '@/utils/encoding';

import {
    credentialOpen,
    credentialSeal,
    credentialStoreDelete,
    credentialStoreOpen,
    StoreCryptoError,
} from '../../modules/native-ratls/src/index';

const DIR = 'credentials';
const INDEX = 'index';
const AAD_DOMAIN = 'privasys-credential-store/v1';
/** Credentials kept unused in the pool for one source check, at most. */
export const POOL_PER_SOURCE = 3;
/** Credentials in the store, at most. */
export const MAX_CREDENTIALS = 400;

const FILE_ID = /^[0-9a-f]{32}$/;

/** What the index says of one credential. The credential itself is in its own file. */
export interface CredentialEntry {
    /** The file it is in: 32 hex characters. */
    id: string;
    /** The app (OAuth client id) it is for, or '' while it waits in the pool for one. */
    appId: string;
    /** The source check (its jti) it was issued from. */
    source: string;
    /** The native alias of its holder key. */
    holderKey: string;
    /** RFC 7638 thumbprint of its holder key (its cnf.jwk). */
    thumbprint: string;
    /** When it expires, Unix seconds. */
    exp: number;
    /** Registered with an app (presented): never dropped to make room. */
    bound: boolean;
    /** When it was stored, Unix seconds. */
    storedAt: number;
}

/** The store is full of credentials apps are bound to: nothing is dropped, the write is refused. */
export class StoreFull extends Error {
    constructor() {
        super('the credential store is full of credentials in use');
        this.name = 'StoreFull';
    }
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const fromUtf8 = (b: Uint8Array) => new TextDecoder().decode(b);

function aadFor(fileId: string): string {
    return bytesToHex(utf8(`${AAD_DOMAIN}\u0000${fileId}`));
}

function dir(): Directory {
    const d = new Directory(Paths.cache, DIR);
    if (!d.exists) d.create({ intermediates: true });
    return d;
}

/** Writes one after another, never two at once. */
let queue: Promise<unknown> = Promise.resolve();
function serial<T>(work: () => Promise<T> | T): Promise<T> {
    const next = queue.then(work, work);
    queue = next.catch(() => undefined);
    return next;
}

function sealTo(fileId: string, value: unknown): void {
    const sealed = credentialSeal(aadFor(fileId), bytesToHex(utf8(JSON.stringify(value))));
    const tmp = new File(dir(), `${fileId}.tmp`);
    if (tmp.exists) tmp.delete();
    tmp.create();
    tmp.write(hexToBytes(sealed));
    const target = new File(dir(), fileId);
    if (target.exists) target.delete();
    tmp.move(target);
}

/** The value sealed in a file, or null when there is none. Deletes a file that does not open under the loaded key. */
async function openFrom<T>(fileId: string): Promise<T | null> {
    const f = new File(dir(), fileId);
    if (!f.exists) return null;
    try {
        const pt = credentialOpen(bytesToHex(await f.bytes()), aadFor(fileId));
        return JSON.parse(fromUtf8(hexToBytes(pt))) as T;
    } catch (e) {
        if (e instanceof StoreCryptoError && e.kind === 'auth_failed') {
            f.delete();
            return null;
        }
        throw e;
    }
}

function validEntry(e: unknown): e is CredentialEntry {
    const x = e as CredentialEntry;
    return (
        !!x &&
        typeof x.id === 'string' && FILE_ID.test(x.id) &&
        typeof x.appId === 'string' &&
        typeof x.source === 'string' && x.source !== '' &&
        typeof x.holderKey === 'string' && x.holderKey !== '' &&
        typeof x.thumbprint === 'string' && x.thumbprint !== '' &&
        Number.isSafeInteger(x.exp) &&
        typeof x.bound === 'boolean' &&
        Number.isSafeInteger(x.storedAt)
    );
}

async function readIndex(): Promise<CredentialEntry[]> {
    const raw = await openFrom<unknown>(INDEX);
    return Array.isArray(raw) ? raw.filter(validEntry) : [];
}

function writeIndex(entries: CredentialEntry[]): void {
    sealTo(INDEX, entries);
}

function newFileId(): string {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return bytesToHex(b);
}

/**
 * Open the store: load its key. Returns "reset" when the key was permanently
 * gone and every file has been dropped (the caller then deregisters and
 * revokes the holder keys before any new registration). Throws
 * StoreCryptoError "key_unavailable" when the phone cannot give the key now.
 */
export function openStore(): Promise<'ready' | 'reset'> {
    return serial(() => {
        const state = credentialStoreOpen();
        if (state === 'reset') {
            const d = new Directory(Paths.cache, DIR);
            if (d.exists) d.delete();
            return 'reset';
        }
        if (state === 'new') {
            // A new key opens nothing kept under an old one.
            const d = new Directory(Paths.cache, DIR);
            if (d.exists) d.delete();
        }
        return 'ready';
    });
}

/** Every credential the index names. */
export function listCredentials(): Promise<CredentialEntry[]> {
    return serial(readIndex);
}

/** The credential (its SD-JWT VC, as received) in a file, or null. */
export async function readCredential(id: string): Promise<string | null> {
    if (!FILE_ID.test(id)) return null;
    return serial(async () => {
        const v = await openFrom<{ id?: string; credential?: unknown }>(id);
        // A file that opens is the store's, but it must also say it is this one.
        return v && v.id === id && typeof v.credential === 'string' ? v.credential : null;
    });
}

/**
 * Keep a credential. The pool for its source keeps at most POOL_PER_SOURCE
 * unbound credentials and the store at most MAX_CREDENTIALS: the oldest
 * unbound ones go first, and when only bound ones would have to go, nothing
 * is written (StoreFull).
 */
export function putCredential(
    entry: Omit<CredentialEntry, 'id' | 'storedAt' | 'bound'>,
    credential: string,
    nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<CredentialEntry> {
    return serial(async () => {
        const index = await readIndex();
        const kept: CredentialEntry = { ...entry, id: newFileId(), bound: false, storedAt: nowSeconds };
        const oldestFirst = (a: CredentialEntry, b: CredentialEntry) => a.storedAt - b.storedAt;
        const drop = new Set<string>();
        const pool = index.filter((e) => !e.bound && e.source === entry.source).sort(oldestFirst);
        for (const e of pool.slice(0, Math.max(0, pool.length + 1 - POOL_PER_SOURCE))) drop.add(e.id);
        const remaining = index.length - drop.size;
        if (remaining + 1 > MAX_CREDENTIALS) {
            const spare = index.filter((e) => !e.bound && !drop.has(e.id)).sort(oldestFirst);
            const need = remaining + 1 - MAX_CREDENTIALS;
            if (spare.length < need) throw new StoreFull();
            for (const e of spare.slice(0, need)) drop.add(e.id);
        }
        sealTo(kept.id, { id: kept.id, credential });
        writeIndex([...index.filter((e) => !drop.has(e.id)), kept]);
        for (const id of drop) {
            const f = new File(dir(), id);
            if (f.exists) f.delete();
        }
        return kept;
    });
}

/** Mark a credential as registered with its app: it is never dropped to make room. */
export function markBound(id: string): Promise<void> {
    return serial(async () => {
        const index = await readIndex();
        if (!index.some((e) => e.id === id)) return;
        writeIndex(index.map((e) => (e.id === id ? { ...e, bound: true } : e)));
    });
}

/** Give a pooled credential to an app and mark it bound (it was presented to that app and registered). */
export function assignToApp(id: string, appId: string): Promise<void> {
    return serial(async () => {
        if (appId === '') throw new Error('an app is named');
        const index = await readIndex();
        const e = index.find((x) => x.id === id);
        if (!e || (e.appId !== '' && e.appId !== appId)) throw new Error('the credential is another app\'s');
        writeIndex(index.map((x) => (x.id === id ? { ...x, appId, bound: true } : x)));
    });
}

/** Forget a credential: its index entry and its file. */
export function removeCredential(id: string): Promise<void> {
    return serial(async () => {
        const index = await readIndex();
        writeIndex(index.filter((e) => e.id !== id));
        if (FILE_ID.test(id)) {
            const f = new File(dir(), id);
            if (f.exists) f.delete();
        }
    });
}

/**
 * Tidy the store: drop expired credentials, index entries whose file is gone,
 * and files the index does not name (left by an interrupted write). Returns
 * the entries dropped for expiry, so their holder keys can be removed.
 */
export function sweepStore(nowSeconds: number = Math.floor(Date.now() / 1000)): Promise<CredentialEntry[]> {
    return serial(async () => {
        const index = await readIndex();
        const d = dir();
        const expired = index.filter((e) => e.exp <= nowSeconds);
        const live = index.filter((e) => e.exp > nowSeconds && new File(d, e.id).exists);
        if (live.length !== index.length) writeIndex(live);
        const named = new Set([INDEX, ...live.map((e) => e.id)]);
        for (const entry of d.list()) {
            if (entry instanceof File && !named.has(entry.name)) entry.delete();
        }
        return expired;
    });
}

/** Wipe the store: every file and the key (wiping the wallet). */
export function wipeStore(): Promise<void> {
    return serial(() => {
        const d = new Directory(Paths.cache, DIR);
        if (d.exists) d.delete();
        credentialStoreDelete();
    });
}
