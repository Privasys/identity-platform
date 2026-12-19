// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The camera runs only while a scanner is the screen shown. A screen a scan
 * opens is pushed over the scanner, which stays mounted, and a mounted
 * CameraView keeps the camera on (the green indicator stayed lit after a
 * sign-in). So each CameraView is rendered only while its screen is focused.
 */

import { readFileSync } from 'fs';
import { join } from 'path';

const source = (route: string) => readFileSync(join(__dirname, '../routes', route), 'utf8');

describe.each(['scan.tsx', 'device-add.tsx'])('the camera of %s', (route) => {
    const src = source(route);

    it('reads whether its screen is shown', () => {
        expect(src).toMatch(/const focused = useIsFocused\(\);/);
    });

    it('exists only while it is', () => {
        const views = [...src.matchAll(/<CameraView/g)].length;
        expect(views).toBeGreaterThan(0);
        expect([...src.matchAll(/\{focused && <CameraView/g)]).toHaveLength(views);
    });
});
