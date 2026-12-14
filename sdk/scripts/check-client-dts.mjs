// Checks dist/privasys-auth-client.d.ts after a build: the bundle's real
// global has exactly the members the file declares, and a page written
// against the file alone compiles.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const code = readFileSync('dist/privasys-auth-client.iife.js', 'utf8');
const g = {};
const P = new Function('window', 'document', 'self', 'globalThis', `${code};return Privasys;`)(g, {}, g, g);
const actual = Object.keys(P).sort();
const dts = readFileSync('dist/privasys-auth-client.d.ts', 'utf8');
const block = dts.match(/export interface PrivasysGlobal \{([\s\S]*?)\n\}/);
if (!block) throw new Error('check-client-dts: no PrivasysGlobal');
const declared = [...block[1].matchAll(/^\s+(\w+): typeof/gm)].map((m) => m[1]).sort();
if (actual.join() !== declared.join()) {
    throw new Error(`check-client-dts: the bundle has ${actual.join(', ')} but the file declares ${declared.join(', ')}`);
}
execFileSync(process.execPath, ['node_modules/typescript/bin/tsc', '--noEmit', '--strict', '--target', 'es2020',
    '--module', 'esnext', '--moduleResolution', 'bundler', '--lib', 'es2020,dom', '--skipLibCheck', 'false',
    'test/dts-consumer/page.ts'], { stdio: 'inherit' });
console.log(`privasys-auth-client.d.ts: ${declared.length} members match the bundle; a page using it compiles`);
