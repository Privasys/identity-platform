// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The credential store: files sealed under the store key and bound to their
 * id, an index, caps that never drop a bound credential, and the three ways
 * the key can fail (not now, a file that is not the store's, the key gone).
 */

// An in-memory file system with the parts of expo-file-system the store uses.
jest.mock('expo-file-system', () => {
    const files = new Map<string, Uint8Array>();
    const dirs = new Set<string>();
    const join = (...p: string[]) => p.join('/');
    class Directory {
        uri: string;
        constructor(parent: { uri: string } | string, name: string) {
            this.uri = join(typeof parent === 'string' ? parent : parent.uri, name);
        }
        get exists() {
            return dirs.has(this.uri);
        }
        create() {
            dirs.add(this.uri);
        }
        delete() {
            dirs.delete(this.uri);
            for (const k of [...files.keys()]) if (k.startsWith(`${this.uri}/`)) files.delete(k);
        }
        list() {
            return [...files.keys()]
                .filter((k) => k.startsWith(`${this.uri}/`) && !k.slice(this.uri.length + 1).includes('/'))
                .map((k) => new File(this, k.slice(this.uri.length + 1)));
        }
    }
    class File {
        uri: string;
        name: string;
        constructor(parent: { uri: string }, name: string) {
            this.uri = join(parent.uri, name);
            this.name = name;
        }
        get exists() {
            return files.has(this.uri);
        }
        create() {
            files.set(this.uri, new Uint8Array());
        }
        write(b: Uint8Array) {
            files.set(this.uri, b);
        }
        async bytes() {
            return files.get(this.uri) as Uint8Array;
        }
        delete() {
            files.delete(this.uri);
        }
        move(to: File) {
            files.set(to.uri, files.get(this.uri) as Uint8Array);
            files.delete(this.uri);
        }
    }
    return { Directory, File, Paths: { cache: { uri: 'cache' } }, mockFiles: files, mockDirs: dirs };
});

// A stand-in for the library's AES-256-GCM: the "sealed" form carries the AAD,
// so opening under another AAD fails as auth_failed does.
jest.mock('../../modules/native-ratls/src/index', () => {
    class StoreCryptoError extends Error {
        kind: string;
        constructor(kind: string, message: string) {
            super(message);
            this.kind = kind;
        }
    }
    const state = { loaded: true, next: 'ready' as string };
    return {
        StoreCryptoError,
        mockKey: state,
        credentialStoreOpen: jest.fn(() => {
            if (state.next === 'unavailable') throw new StoreCryptoError('key_unavailable', 'locked');
            return state.next;
        }),
        credentialStoreDelete: jest.fn(),
        credentialSeal: (aad: string, pt: string) => {
            if (!state.loaded) throw new StoreCryptoError('key_unavailable', 'locked');
            return `${aad.length.toString(16).padStart(4, '0')}${aad}${pt}`;
        },
        credentialOpen: (sealed: string, aad: string) => {
            if (!state.loaded) throw new StoreCryptoError('key_unavailable', 'locked');
            const n = parseInt(sealed.slice(0, 4), 16);
            if (sealed.slice(4, 4 + n) !== aad) throw new StoreCryptoError('auth_failed', 'tag');
            return sealed.slice(4 + n);
        },
    };
});

import { readFileSync } from 'fs';
import { join } from 'path';

import {
    listCredentials,
    MAX_CREDENTIALS,
    markBound,
    openStore,
    POOL_PER_SOURCE,
    putCredential,
    readCredential,
    removeCredential,
    StoreFull,
    sweepStore,
    wipeStore,
} from '@/services/credential-store';

const fsMock = jest.requireMock('expo-file-system') as { mockFiles: Map<string, Uint8Array>; mockDirs: Set<string> };
const keyMock = (jest.requireMock('../../modules/native-ratls/src/index') as { mockKey: { loaded: boolean; next: string } }).mockKey;

const entry = (over: Partial<{ appId: string; source: string; exp: number }> = {}) => ({
    appId: 'app-1',
    source: 'jti-1',
    holderKey: 'privasys.cred-holder.k1',
    thumbprint: 'tp-1',
    exp: 2_000_000_000,
    ...over,
});
const filesIn = () => [...fsMock.mockFiles.keys()].filter((k) => k.startsWith('cache/credentials/')).map((k) => k.split('/').pop());

beforeEach(async () => {
    fsMock.mockFiles.clear();
    fsMock.mockDirs.clear();
    keyMock.loaded = true;
    keyMock.next = 'ready';
});

describe('the credential store', () => {
    it('keeps a credential sealed in its own file, named by the index', async () => {
        const kept = await putCredential(entry(), 'eyJ.sd-jwt~', 1000);
        expect(kept.id).toMatch(/^[0-9a-f]{32}$/);
        expect(await listCredentials()).toEqual([{ ...entry(), id: kept.id, bound: false, storedAt: 1000 }]);
        expect(await readCredential(kept.id)).toBe('eyJ.sd-jwt~');
        expect(filesIn().sort()).toEqual([kept.id, 'index'].sort());
    });

    it('does not open a file copied over another: it is deleted, never read as the other', async () => {
        const a = await putCredential(entry({ source: 'a' }), 'A', 1);
        const b = await putCredential(entry({ source: 'b' }), 'B', 2);
        fsMock.mockFiles.set(`cache/credentials/${b.id}`, fsMock.mockFiles.get(`cache/credentials/${a.id}`) as Uint8Array);
        expect(await readCredential(b.id)).toBeNull();
        expect(filesIn()).not.toContain(b.id);
        expect(await readCredential(a.id)).toBe('A');
    });

    it('touches nothing when the key is not available now', async () => {
        const a = await putCredential(entry(), 'A', 1);
        const before = new Map(fsMock.mockFiles);
        keyMock.loaded = false;
        await expect(readCredential(a.id)).rejects.toMatchObject({ kind: 'key_unavailable' });
        await expect(listCredentials()).rejects.toMatchObject({ kind: 'key_unavailable' });
        await expect(putCredential(entry(), 'B', 2)).rejects.toMatchObject({ kind: 'key_unavailable' });
        expect(fsMock.mockFiles).toEqual(before);
        keyMock.next = 'unavailable';
        await expect(openStore()).rejects.toMatchObject({ kind: 'key_unavailable' });
        expect(fsMock.mockFiles).toEqual(before);
    });

    it('drops every file when the key is permanently gone, or new', async () => {
        await putCredential(entry(), 'A', 1);
        keyMock.next = 'reset';
        await expect(openStore()).resolves.toBe('reset');
        expect(filesIn()).toEqual([]);
        await putCredential(entry(), 'B', 2);
        keyMock.next = 'new';
        await expect(openStore()).resolves.toBe('ready');
        expect(filesIn()).toEqual([]);
        keyMock.next = 'ready';
        await putCredential(entry(), 'C', 3);
        await expect(openStore()).resolves.toBe('ready');
        expect(filesIn()).toHaveLength(2);
    });

    it(`keeps at most ${POOL_PER_SOURCE} pooled per source check, dropping the oldest unbound`, async () => {
        const ids: string[] = [];
        for (let i = 0; i < POOL_PER_SOURCE + 2; i++) ids.push((await putCredential(entry(), `c${i}`, i)).id);
        const left = (await listCredentials()).map((e) => e.id);
        expect(left).toEqual(ids.slice(-POOL_PER_SOURCE));
        expect(filesIn()).toHaveLength(POOL_PER_SOURCE + 1);
        // Another source has its own pool.
        await putCredential(entry({ source: 'jti-2' }), 'other', 99);
        expect(await listCredentials()).toHaveLength(POOL_PER_SOURCE + 1);
    });

    it('never drops a bound credential to make room: the write is refused instead', async () => {
        // Bound credentials from distinct sources fill the store.
        for (let i = 0; i < MAX_CREDENTIALS; i++) {
            const e = await putCredential(entry({ source: `s${i}` }), 'x', i);
            await markBound(e.id);
        }
        await expect(putCredential(entry({ source: 'new' }), 'y', 10_000)).rejects.toBeInstanceOf(StoreFull);
        const all = await listCredentials();
        expect(all).toHaveLength(MAX_CREDENTIALS);
        expect(all.every((e) => e.bound)).toBe(true);
    }, 30_000);

    it('drops the oldest unbound credential when the store is full', async () => {
        const first = await putCredential(entry({ source: 's-old' }), 'old', 0);
        for (let i = 1; i < MAX_CREDENTIALS; i++) {
            const e = await putCredential(entry({ source: `s${i}` }), 'x', i);
            await markBound(e.id);
        }
        const added = await putCredential(entry({ source: 'new' }), 'y', 10_000);
        const ids = (await listCredentials()).map((e) => e.id);
        expect(ids).toContain(added.id);
        expect(ids).not.toContain(first.id);
        expect(ids).toHaveLength(MAX_CREDENTIALS);
    }, 30_000);

    it('sweeps expired credentials, entries whose file is gone, and files the index does not name', async () => {
        const old = await putCredential(entry({ source: 'a', exp: 100 }), 'old', 1);
        const live = await putCredential(entry({ source: 'b', exp: 10_000 }), 'live', 2);
        const gone = await putCredential(entry({ source: 'c', exp: 10_000 }), 'gone', 3);
        fsMock.mockFiles.delete(`cache/credentials/${gone.id}`);
        fsMock.mockFiles.set('cache/credentials/deadbeefdeadbeefdeadbeefdeadbeef', new Uint8Array([1]));
        fsMock.mockFiles.set('cache/credentials/x.tmp', new Uint8Array([1]));
        const expired = await sweepStore(500);
        expect(expired.map((e) => e.id)).toEqual([old.id]);
        expect((await listCredentials()).map((e) => e.id)).toEqual([live.id]);
        expect(filesIn().sort()).toEqual([live.id, 'index'].sort());
    });

    it('forgets a credential, and treats an index that does not open as empty', async () => {
        const a = await putCredential(entry(), 'A', 1);
        await removeCredential(a.id);
        expect(await listCredentials()).toEqual([]);
        expect(filesIn()).toEqual(['index']);
        const b = await putCredential(entry(), 'B', 2);
        // An index that is not the store's: dropped, and its files swept as orphans.
        const other = fsMock.mockFiles.get(`cache/credentials/${b.id}`) as Uint8Array;
        fsMock.mockFiles.set('cache/credentials/index', other);
        expect(await listCredentials()).toEqual([]);
        await sweepStore(1);
        expect(filesIn()).not.toContain(b.id);
    });

    it('reads as an empty store when the OS purged the cache directory, with the key still kept', async () => {
        const a = await putCredential(entry(), 'A', 1);
        // The OS clears the cache under storage pressure: the directory and its files go.
        fsMock.mockFiles.clear();
        fsMock.mockDirs.clear();
        await expect(openStore()).resolves.toBe('ready');
        await expect(listCredentials()).resolves.toEqual([]);
        await expect(readCredential(a.id)).resolves.toBeNull();
        await expect(sweepStore(2)).resolves.toEqual([]);
        // And it keeps working: new credentials are kept as before.
        const b = await putCredential(entry(), 'B', 3);
        await expect(readCredential(b.id)).resolves.toBe('B');
    });

    it('wipes every file and the key', async () => {
        await putCredential(entry(), 'A', 1);
        await wipeStore();
        expect(filesIn()).toEqual([]);
        const native = jest.requireMock('../../modules/native-ratls/src/index') as { credentialStoreDelete: jest.Mock };
        expect(native.credentialStoreDelete).toHaveBeenCalled();
    });
});

describe('where the store lives', () => {
    const read = (p: string) => readFileSync(join(__dirname, p), 'utf8');

    it('is in the cache directory, which no platform backup takes', () => {
        expect(read('../services/credential-store.ts')).toMatch(/new Directory\(Paths\.cache, DIR\)/);
    });

    it('is never read by the device sync or the profile backup', () => {
        for (const p of ['../services/device-sync.ts', '../services/profile-backup.ts']) {
            expect(read(p)).not.toMatch(/credential-store|CREDENTIAL_STORE|credentialOpen/);
        }
    });

    it('gives JavaScript no way to reach the store key', () => {
        const ts = read('../../modules/native-ratls/src/index.ts');
        // Only a state comes back from opening; the key and keystore answers never do.
        expect(ts).not.toMatch(/store_key|cryptoKeystore|aes256gcm_key_(new|restore|delete)/);
        const swift = read('../../modules/native-ratls/ios/NativeRaTlsModule.swift');
        const kotlin = read('../../modules/native-ratls/android/src/main/java/org/privasys/nativeratls/NativeRaTlsModule.kt');
        for (const m of [swift, kotlin]) {
            expect(m).not.toMatch(/Function\("[^"]*[Kk]eystore[^"]*"\)/);
            expect(m).toMatch(/Function\("credentialStoreOpen"\)/);
        }
    });
});
