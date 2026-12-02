// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * In-memory ring buffer for the wallet's console output.
 *
 * We patch `console.{log,info,warn,error,debug}` once at app start
 * so every existing call site is captured without further changes.
 * The buffer is bounded so it cannot grow without limit on long
 * sessions; the oldest entries are dropped first.
 *
 * It is also kept on disk, in the app's cache folder, which neither iCloud nor
 * Android backs up (it names the apps the holder used): the current session in
 * one file, written a second after each line (at once for a warning or an
 * error), and the session before it in another. A tester who restarted the
 * app after a problem exported an empty log (2026-12-01); the export now
 * carries the previous session too. Clearing the logs deletes both files.
 *
 * Two consumers:
 *  - the "View Logs" / "Export Logs" entries in Settings.
 *  - the "Report Error" preview on the Connect error screen,
 *    which uses {@link buildErrorReport} to produce a single
 *    self-contained text blob the user reads before sending it to support
 *    (see services/error-report.ts) or copies to the clipboard.
 */

import Constants from 'expo-constants';
import { Platform } from 'react-native';

export type LogLevel = 'log' | 'info' | 'warn' | 'error' | 'debug';

export interface LogEntry {
    /** Unix epoch milliseconds at the time of capture. */
    ts: number;
    level: LogLevel;
    /** Already-stringified message. */
    msg: string;
}

const MAX_ENTRIES = 500;

const buffer: LogEntry[] = [];
let installed = false;
/** The previous session as it was written to disk, or empty. */
let previous = '';
let flushTimer: ReturnType<typeof setTimeout> | undefined;

const LOG_DIR = 'logs';
/** The longest one line may be, and the most one session's file may hold. */
const MAX_LINE_CHARS = 2_000;
export const MAX_FILE_CHARS = 256 * 1024;

/** The two log files, or null where there is no file system (tests, web). */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function logFiles(): { dir: any; current: any; previous: any } | null {
    if (Platform.OS === 'web') return null;
    try {
        // Loaded here: this module is imported first thing at start, and in
        // tests there is no native file system.
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { Directory, File, Paths } = require('expo-file-system');
        const dir = new Directory(Paths.cache, LOG_DIR);
        return { dir, current: new File(dir, 'current.log'), previous: new File(dir, 'previous.log') };
    } catch {
        return null;
    }
}

/** Write this session's lines to disk. Never throws. */
function flush(): void {
    flushTimer = undefined;
    try {
        const f = logFiles();
        if (!f) return;
        if (!f.dir.exists) f.dir.create({ intermediates: true });
        if (!f.current.exists) f.current.create();
        f.current.write(formatLogs(buffer).slice(-MAX_FILE_CHARS));
    } catch {
        // Never let logging crash the app.
    }
}

function scheduleFlush(level: LogLevel): void {
    if (level === 'warn' || level === 'error') {
        if (flushTimer) clearTimeout(flushTimer);
        flush();
        return;
    }
    if (!flushTimer) flushTimer = setTimeout(flush, 1000);
}

/**
 * 1.5.13 and 1.5.14 kept the log in the document folder, which iCloud backs up,
 * and with the start of what enclaves answered. Deleted, never carried over.
 */
function deleteBackedUpLogs(): void {
    if (Platform.OS === 'web') return;
    try {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const { Directory, Paths } = require('expo-file-system');
        const old = new Directory(Paths.document, LOG_DIR);
        if (old.exists) old.delete();
    } catch {
        /* none, or no file system */
    }
}

/** At start: the last session's file becomes the previous one. */
function rotate(): void {
    deleteBackedUpLogs();
    try {
        const f = logFiles();
        if (!f || !f.current.exists) return;
        previous = f.current.textSync();
        if (f.previous.exists) f.previous.delete();
        f.previous.create();
        f.previous.write(previous);
        f.current.delete();
    } catch {
        previous = '';
    }
}

function stringifyArg(arg: unknown): string {
    if (arg instanceof Error) {
        return arg.stack ?? `${arg.name}: ${arg.message}`;
    }
    if (typeof arg === 'string') return arg;
    try {
        return JSON.stringify(arg);
    } catch {
        return String(arg);
    }
}

/**
 * The backstop: whatever a line was given, nothing shaped like a token reaches
 * the log. A JWT or SD-JWT, whole or cut off, with its disclosures, and any run
 * of 100 base64 characters or more. A measurement is 64 or 96 hex characters,
 * so it stays. Not a licence to log content: names and dates have no shape.
 */
export function redactTokens(s: string): string {
    return s
        .replace(/eyJ[A-Za-z0-9_-]{5,}(?:[.~][A-Za-z0-9_-]*)*/g, '[removed]')
        .replace(/[A-Za-z0-9+/_-]{100,}={0,2}/g, '[removed]');
}

function push(level: LogLevel, args: unknown[]): void {
    // Before the cut, so a token cannot be shortened below its shape.
    const full = redactTokens(args.map(stringifyArg).join(' '));
    const msg = full.length > MAX_LINE_CHARS ? `${full.slice(0, MAX_LINE_CHARS)}…` : full;
    buffer.push({ ts: Date.now(), level, msg });
    if (buffer.length > MAX_ENTRIES) {
        buffer.splice(0, buffer.length - MAX_ENTRIES);
    }
    scheduleFlush(level);
}

/** Patch the global console once. Idempotent. */
export function installLogCapture(): void {
    if (installed) return;
    installed = true;
    rotate();

    const levels: LogLevel[] = ['log', 'info', 'warn', 'error', 'debug'];
    for (const level of levels) {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const original = (console as any)[level]?.bind(console) as
            | ((...a: unknown[]) => void)
            | undefined;
        if (!original) continue;
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (console as any)[level] = (...args: unknown[]) => {
            try {
                push(level, args);
            } catch {
                // Never let logging crash the app.
            }
            original(...args);
        };
    }
}

/** Snapshot of the current buffer (oldest first). */
export function getLogs(): LogEntry[] {
    return buffer.slice();
}

/** Drop all captured entries, this session's and the previous one, on disk too. */
export function clearLogs(): void {
    buffer.length = 0;
    previous = '';
    if (flushTimer) clearTimeout(flushTimer);
    flushTimer = undefined;
    try {
        const f = logFiles();
        if (f?.current.exists) f.current.delete();
        if (f?.previous.exists) f.previous.delete();
    } catch {
        /* nothing on disk */
    }
}

/** The previous session's log, as written; empty when there is none. */
export function previousSessionLog(): string {
    return previous;
}

function formatEntry(e: LogEntry): string {
    const iso = new Date(e.ts).toISOString();
    return `[${iso}] [${e.level.toUpperCase()}] ${e.msg}`;
}

/** Render the captured buffer as a single newline-joined text blob. */
export function formatLogs(entries: LogEntry[] = buffer): string {
    return entries.map(formatEntry).join('\n');
}

/** Build the version/build header common to every export. */
function buildHeader(): string {
    const extra = (Constants.expoConfig?.extra ?? {}) as Record<string, string | undefined>;
    const lines = [
        `Privasys Wallet`,
        `Version:      ${extra.CODE_VERSION ?? 'unknown'}`,
        `Build Number: ${extra.BUILD_NUMBER ?? 'unknown'}`,
        `Build ID:     ${extra.BUILD_ID ?? 'unknown'}`,
        `Stage:        ${extra.STAGE ?? 'unknown'}`,
        `Commit:       ${extra.COMMIT_HASH ?? 'unknown'}`,
        `Platform:     ${Platform.OS} ${Platform.Version}`,
        `Generated:    ${new Date().toISOString()}`,
    ];
    return lines.join('\n');
}

/** Full export: header, the previous session when there is one, then this one. */
export function buildLogExport(): string {
    const before = previous ? `── Previous session ──\n${previous}\n\n── This session ──\n` : '';
    return `${buildHeader()}\n\n${before}${formatLogs()}\n`;
}

/**
 * Build the body of a manual error report. Includes the displayed error
 * string plus the tail of the log buffer so the on-call engineer has
 * enough context to triage without needing further round-trips.
 */
export function buildErrorReport(
    errorMessage: string | null,
    tail = 80,
): string {
    const slice = buffer.slice(-tail);
    return [
        buildHeader(),
        '',
        '── Error ──',
        errorMessage ?? '(no message)',
        '',
        `── Last ${slice.length} log lines ──`,
        formatLogs(slice),
    ].join('\n');
}
