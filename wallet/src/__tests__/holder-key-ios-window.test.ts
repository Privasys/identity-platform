// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * On iOS, holder keys of verifier credentials sign on an authentication
 * context of their own, usable for 30 s at most, which only a sign-in that
 * presents credentials opens (authenticateForSigning with forHolderKeys).
 * They never ride the shared 60 s signing window, nor a vault approval's or
 * the app lock's Face ID. Checked in the native source, which only compiles
 * on the device build.
 */

import { readFileSync } from 'fs';
import { join } from 'path';

const swift = readFileSync(join(__dirname, '../../modules/native-keys/ios/NativeKeysModule.swift'), 'utf8');
const between = (a: string, b: string) => swift.slice(swift.indexOf(a), swift.indexOf(b, swift.indexOf(a)));

describe('iOS holder keys', () => {
    it('have their own context, capped at 30 seconds by the wallet as well as by the system', () => {
        expect(swift).toMatch(/static let holderKeyPrefix = "privasys\.cred-holder\."/);
        expect(swift).toMatch(/static let holderWindow: TimeInterval = 30/);
        expect(swift).toMatch(/min\(holderWindow, LATouchIDAuthenticationMaximumAllowableReuseDuration\)/);
        const sign = between('private static func signWithHolderContext', 'public func definition');
        expect(sign).toMatch(/!\(0\.\.<holderWindow\)\.contains\(Date\(\)\.timeIntervalSince\(at\)\)/);
        expect(sign).not.toMatch(/signingContext/);
    });

    it('sign only on that context, never on the shared signing window', () => {
        const sign = between('AsyncFunction("sign")', 'AsyncFunction("authenticateForSigning")');
        const holder = sign.indexOf('keyId.hasPrefix(Self.holderKeyPrefix)');
        const shared = sign.indexOf('Self.trySign(tag: tag, data: data, context: Self.signingContext)');
        expect(holder).toBeGreaterThan(-1);
        expect(shared).toBeGreaterThan(holder);
        // The holder branch returns or throws before the shared path.
        expect(sign.slice(holder, shared)).toMatch(/return "\{\\"signature\\"[\s\S]*throw KeyOperationException/);
    });

    it('are covered by a fresh Face ID only when the sign-in asks for them', () => {
        const auth = between('AsyncFunction("authenticateForSigning")', 'AsyncFunction("keyExists")');
        expect(auth).toMatch(/forHolderKeys: Bool\?/);
        expect(auth).toMatch(/if forHolderKeys == true \{\s*Self\.holderContext = ctx\s*Self\.holderVerifiedAt = nil/);
        expect(auth).toMatch(/if success && forHolderKeys == true && Self\.holderContext === ctx \{ Self\.holderVerifiedAt = Date\(\) \}/);
        // The app lock and other step-ups do not pass it.
        const lock = readFileSync(join(__dirname, '../components/AppLock.tsx'), 'utf8');
        expect(lock).toMatch(/authenticateForSigning\(prompt, true\)/);
    });
});
