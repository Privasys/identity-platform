// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/** The wallet's log survives a restart: the previous session is kept and exported. */

const mockDisk = new Map<string, string>();
jest.mock('expo-file-system', () => {
    class Directory {
        name: string;
        constructor(base: string, name: string) {
            this.name = `${base}/${name}`;
        }
        get exists() {
            return [...mockDisk.keys()].some((k) => k.startsWith(`${this.name}/`));
        }
        create() {}
        delete() {
            for (const k of [...mockDisk.keys()]) if (k.startsWith(`${this.name}/`)) mockDisk.delete(k);
        }
    }
    class File {
        readonly path: string;
        constructor(dir: { name: string }, name: string) {
            this.path = `${dir.name}/${name}`;
        }
        get exists() {
            return mockDisk.has(this.path);
        }
        create() {
            mockDisk.set(this.path, '');
        }
        write(s: string) {
            mockDisk.set(this.path, s);
        }
        textSync() {
            return mockDisk.get(this.path) ?? '';
        }
        delete() {
            mockDisk.delete(this.path);
        }
    }
    return { Directory, File, Paths: { document: 'doc', cache: 'cache' } };
});
jest.mock('expo-constants', () => ({ expoConfig: { extra: {} } }));
jest.mock('react-native', () => ({ Platform: { OS: 'android', Version: 37 } }));

it('keeps the last session across a restart, exports it, and clears both', () => {
    // A session that warned, then the app was killed.
    mockDisk.set('cache/logs/current.log', '[2026-12-01T21:00:00.000Z] [WARN] register push token failed (500)');
    jest.isolateModules(() => {
        const logs = require('@/utils/logs') as typeof import('@/utils/logs');
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        logs.installLogCapture();
        expect(logs.previousSessionLog()).toContain('register push token failed');
        // This session's warning is on disk at once.
        console.warn('[KYC] POST /verify timed out');
        expect(mockDisk.get('cache/logs/current.log')).toContain('timed out');
        const out = logs.buildLogExport();
        expect(out.indexOf('Previous session')).toBeLessThan(out.indexOf('register push token failed'));
        expect(out).toContain('timed out');
        logs.clearLogs();
        expect(mockDisk.has('cache/logs/current.log')).toBe(false);
        expect(mockDisk.has('cache/logs/previous.log')).toBe(false);
        expect(logs.buildLogExport()).not.toContain('register push token failed');
        warn.mockRestore();
    });
});

it('deletes the log an older version left where backups reach, and caps what it keeps', () => {
    mockDisk.clear();
    mockDisk.set('doc/logs/current.log', 'body={"token":"eyJ');
    mockDisk.set('doc/logs/previous.log', 'older');
    jest.isolateModules(() => {
        const logs = require('@/utils/logs') as typeof import('@/utils/logs');
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        logs.installLogCapture();
        expect([...mockDisk.keys()].filter((k) => k.startsWith('doc/'))).toEqual([]);
        expect(logs.buildLogExport()).not.toContain('eyJ');
        for (let i = 0; i < 300; i++) console.warn('x'.repeat(5_000));
        expect(mockDisk.get('cache/logs/current.log')!.length).toBeLessThanOrEqual(logs.MAX_FILE_CHARS);
        expect(logs.getLogs().every((e) => e.msg.length <= 2_001)).toBe(true);
        warn.mockRestore();
    });
});

it('never writes a token to the file, whole or cut off, and keeps measurements', () => {
    mockDisk.clear();
    jest.isolateModules(() => {
        const logs = require('@/utils/logs') as typeof import('@/utils/logs');
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
        logs.installLogCapture();
        const jwt = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl';
        const disclosure = 'WyJzYWx0IiwiZW1haWwiLCJhQGIuYyJd';
        console.warn(`plain ${jwt}~${disclosure}~`);
        console.warn('in an object', { body: JSON.stringify({ token: jwt }) });
        console.warn('cut off', jwt.slice(0, 30));
        console.warn('across the cut', 'x '.repeat(990) + jwt);
        console.warn('long', 'Ab9_'.repeat(30));
        console.warn('in an error', new Error(`refused ${jwt}`));
        console.warn('measurements', 'ab'.repeat(32), 'cd'.repeat(48));
        const file = mockDisk.get('cache/logs/current.log')!;
        for (const secret of ['eyJ', 'c2lnbmF0dXJl', disclosure, 'Ab9_'.repeat(5)]) expect(file).not.toContain(secret);
        expect(file).toContain('[removed]');
        expect(file).toContain('ab'.repeat(32));
        expect(file).toContain('cd'.repeat(48));
        warn.mockRestore();
    });
});
