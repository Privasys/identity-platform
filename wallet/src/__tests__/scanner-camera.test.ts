// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A camera runs only while its screen is the one shown. A screen pushed over
 * another (what a scan opens, a sign-in from a notification) leaves it
 * mounted, and a mounted camera keeps running (the green indicator stayed lit
 * after a sign-in). So every camera is rendered only while its screen is
 * focused: the QR scanners, the ID check's document reader and selfie, and the
 * sign-in's presence selfie.
 */

import { readdirSync, readFileSync } from 'fs';
import { join, relative, sep } from 'path';

const source = (file: string) => readFileSync(join(__dirname, '..', file), 'utf8');

const CAMERA_FILES = ['routes/scan.tsx', 'routes/device-add.tsx', 'routes/kyc-capture.tsx', 'components/connect/PresenceSelfieStep.tsx'];

it('lists every file in the wallet that shows a camera', () => {
    const root = join(__dirname, '..');
    const found: string[] = [];
    const walk = (dir: string) => {
        for (const e of readdirSync(dir, { withFileTypes: true })) {
            const path = join(dir, e.name);
            if (e.isDirectory()) {
                if (e.name !== '__tests__') walk(path);
            } else if (e.name.endsWith('.tsx') && /<(CameraView|MrzScanner)\s/.test(readFileSync(path, 'utf8'))) {
                found.push(relative(root, path).split(sep).join('/'));
            }
        }
    };
    walk(root);
    expect(found.sort()).toEqual([...CAMERA_FILES].sort());
});

describe.each(CAMERA_FILES)('the cameras of %s', (file) => {
    const src = source(file);

    it('reads whether its screen is shown', () => {
        expect(src).toMatch(/const focused = useIsFocused\(\);/);
    });

    it('exists only while it is', () => {
        const views = [...src.matchAll(/<CameraView\s/g)].length;
        expect(views).toBeGreaterThan(0);
        expect([...src.matchAll(/\{focused && <CameraView/g)]).toHaveLength(views);
        // The ID check's document reader is a camera too.
        const readers = [...src.matchAll(/<MrzScanner/g)].length;
        expect([...src.matchAll(/\{MrzScanner && focused && \(/g)]).toHaveLength(readers);
    });

});
