// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * npm run i18n: check every pack, write en-GB.page.json and manifest.ts.
 *   --check      fail when either file is stale, write nothing (CI)
 *   --out <dir>  also write the packs as served: <dir>/<version>/<tag>.json
 */

import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildI18n } from './i18n-build';

const dir = 'src/i18n';
const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
const en = JSON.parse(readFileSync(join(dir, 'en-GB.json'), 'utf8'));
const packs: Record<string, unknown> = {};
for (const f of readdirSync(join(dir, 'packs')).filter((n) => n.endsWith('.json'))) {
    packs[f.slice(0, -5)] = JSON.parse(readFileSync(join(dir, 'packs', f), 'utf8'));
}
const b = buildI18n(en, packs, sha256);
const files: [string, string][] = [[join(dir, 'en-GB.page.json'), b.pageJson], [join(dir, 'manifest.ts'), b.manifestTs]];
const args = process.argv.slice(2);
if (args.includes('--check')) {
    const stale = files.filter(([p, s]) => {
        try { return readFileSync(p, 'utf8').replace(/\r\n/g, '\n') !== s; } catch { return true; }
    });
    if (stale.length) {
        console.error(`stale: ${stale.map(([p]) => p).join(', ')}; run npm run i18n`);
        process.exit(1);
    }
} else {
    for (const [p, s] of files) writeFileSync(p, s);
}
const out = args.indexOf('--out');
if (out >= 0) {
    const target = join(args[out + 1], b.version || 'none');
    mkdirSync(target, { recursive: true });
    for (const [tag, bytes] of Object.entries(b.served)) writeFileSync(join(target, `${tag}.json`), bytes);
}
console.log(`i18n: ${Object.keys(b.served).length} packs, version ${b.version || '(none)'}`);
