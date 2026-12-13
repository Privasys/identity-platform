// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A device sign-in's passkey signs over what its card showed: the binding
 * (privasys-device-signin/v1) reaches both ceremonies as the challenge to ask
 * for, and the card shows the device's facts, never a page or a browser.
 */

import { readFileSync } from 'fs';
import { join } from 'path';

const read = (p: string) => readFileSync(join(__dirname, p), 'utf8');

describe('a device sign-in', () => {
    it('asks both ceremonies to sign its binding', () => {
        const connect = read('../routes/connect.tsx');
        expect(connect).toMatch(/deviceBinding: payload\.deviceCard\?\.binding/);
        expect(connect).toMatch(/sessionRelayArg,\s*\/\/[^\n]*\n\s*payload\.deviceCard\?\.binding,/);
        const fido2 = read('../services/fido2.ts');
        // The binding is the challenge asked for, and a server that returns another is refused.
        expect(fido2).toMatch(/\} else if \(deviceBinding\) \{\s*bindingChallengeB64 = deviceBinding;/);
        expect(fido2).toMatch(/\} else if \(opts\?\.deviceBinding\) \{\s*bindingChallengeB64 = opts\.deviceBinding;/);
        expect(fido2.match(/options\.challenge !== bindingChallengeB64/g)?.length).toBe(2);
    });

    it('shows the device card, never the page and browser rows', () => {
        const step = read('../components/connect/SignInStep.tsx');
        expect(step).toMatch(/\{qr\.device \? \(\s*<DeviceFacts qr=\{qr\} \/>/);
        const card = read('../components/connect/DeviceFacts.tsx');
        expect(card).toMatch(/connect\.deviceCodeCheck/);
        expect(card).toMatch(/connect\.deviceAccess/);
        expect(card).not.toMatch(/requestPage|requestBrowser|noPageNamed|unknownBrowser/);
    });
});
