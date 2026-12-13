// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Every ra-tls-clients function the native glue calls is declared where the
 * compiler looks for it: in ios/include/ratls_mobile.h for Swift (the app and
 * the key store device test), and as an extern in ratls_jni.c for Android.
 *
 * ra-tls-clients' own header leaves some out (ratls_crypto and
 * ratls_crypto_keystore), so copying it over this one dropped them and broke
 * the iOS build of 1.5.31. This catches that before CI's iOS job does.
 */

import * as fs from 'fs';
import * as path from 'path';

const MODULE = path.join(__dirname, '../../modules/native-ratls');

function filesUnder(dir: string, ext: string): string[] {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) return filesUnder(p, ext);
        return e.name.endsWith(ext) ? [p] : [];
    });
}

/** The ratls_* functions called in these sources. */
function called(files: string[]): Set<string> {
    const out = new Set<string>();
    for (const f of files) {
        for (const m of fs.readFileSync(f, 'utf8').matchAll(/\b(ratls_[a-z_]+)\s*\(/g)) out.add(m[1]);
    }
    return out;
}

/** The ratls_* functions a C source declares (a prototype at the start of a line, extern or not). */
function declared(source: string): Set<string> {
    const out = new Set<string>();
    for (const m of source.matchAll(/^(?:extern\s+)?[A-Za-z_][\w\s]*?\*?\s*(ratls_[a-z_]+)\s*\(/gm)) out.add(m[1]);
    return out;
}

describe('the native glue declares every ra-tls-clients function it calls', () => {
    it('in the iOS header, for the app and the device test', () => {
        const header = declared(fs.readFileSync(path.join(MODULE, 'ios/include/ratls_mobile.h'), 'utf8'));
        const swift = called([...filesUnder(path.join(MODULE, 'ios'), '.swift'), ...filesUnder(path.join(MODULE, 'ios-device-test'), '.swift')]);
        expect(swift.size).toBeGreaterThan(5);
        for (const name of ['ratls_crypto', 'ratls_crypto_keystore', 'ratls_verify_quote']) expect(swift).toContain(name);
        expect([...swift].filter((f) => !header.has(f))).toEqual([]);
    });

    it('as externs in the Android JNI glue', () => {
        const jni = fs.readFileSync(path.join(MODULE, 'android/src/main/jni/ratls_jni.c'), 'utf8');
        const externs = new Set([...jni.matchAll(/^extern\s[^;(]*?\b(ratls_[a-z_]+)\s*\(/gm)].map((m) => m[1]));
        const calls = called([path.join(MODULE, 'android/src/main/jni/ratls_jni.c')]);
        for (const e of externs) calls.delete(e);
        expect([...calls]).toEqual([]);
        expect(externs).toContain('ratls_verify_quote');
    });
});
