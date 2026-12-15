// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The Logs screen shows what Clear left. The React Compiler keeps the result
 * of a call it sees no input for, so a getLogs() read on each render showed
 * the cleared entries until the screen was opened again. A source check: the
 * tests run without the compiler, so a render would not show the fault.
 */

import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, '../routes/logs.tsx'), 'utf8');

describe('The Logs screen', () => {
    it('keeps its entries in state', () => {
        expect(src).toMatch(/useState\(\(\) => getLogs\(\)\)/);
        expect(src).not.toMatch(/const entries = getLogs\(\)/);
    });

    it('sets them again when Clear empties the log', () => {
        expect(src).toMatch(/clearLogs\(\);\s*setEntries\(getLogs\(\)\);/);
    });
});
