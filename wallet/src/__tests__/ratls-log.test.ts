// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/** What an enclave answers is never written to the log: tokens, identity details. */

import * as fs from 'fs';
import * as path from 'path';

it('logs an enclave answer by status and size only', () => {
    const src = fs.readFileSync(path.join(__dirname, '../../modules/native-ratls/src/index.ts'), 'utf8');
    const post = src.slice(src.indexOf('export async function post('), src.indexOf('export async function request('));
    expect(post.length).toBeGreaterThan(200);
    const logged = post.split('\n').filter((l) => /console\.\w+\(/.test(l)).join('\n');
    expect(logged).not.toMatch(/body\.(substring|slice)|json\.(substring|slice)|\$\{json\}|\$\{result\.body\}/);
});
