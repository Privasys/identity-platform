// Builds dist/privasys-auth-client.d.ts: the types of the hosted client bundle,
// generated from its source (src/frame-client.ts), so they never drift from it.
// A page that loads the bundle gets `window.Privasys` (and the global
// `Privasys`) typed, and can import the types by name:
//   import type { AppChannel } from './privasys-auth-client';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const out = 'dist/privasys-auth-client.d.ts';
execFileSync(process.execPath, [
    'node_modules/dts-bundle-generator/dist/bin/dts-bundle-generator.js',
    '--project', 'tsconfig.json', '--no-check', '--no-banner', '-o', out, 'src/frame-client.ts',
], { stdio: 'inherit' });

let dts = readFileSync(out, 'utf8');
// The bundle's values, as the entry point exports them at run time (not its
// type-only exports): each becomes a member of the global.
const entry = readFileSync('src/frame-client.ts', 'utf8');
const values = [...entry.matchAll(/^export \{([^}]+)\} from/gm)]
    .flatMap((m) => m[1].split(',').map((n) => n.trim()).filter(Boolean));
for (const v of values) {
    if (!new RegExp(`^export declare (class|function|const) ${v}\\b`, 'm').test(dts)) {
        throw new Error(`client-dts: ${v} is exported at run time but has no declaration`);
    }
}
if (!values.includes('AuthFrame')) throw new Error('client-dts: AuthFrame is not exported');
const members = values.map((v) => `    ${v}: typeof ${v};`).join('\n');
dts = dts.replace(/\nexport \{\};\s*$/, '\n');
dts = `// Types of the hosted Privasys Auth client bundle (privasys-auth-client.iife.js),
// generated from its source. Keep this file next to the bundle you load, and
// update both together.

${dts.trimEnd()}

/** What the bundle puts on the page, as the global \`Privasys\`. */
export interface PrivasysGlobal {
${members}
}

declare global {
    const Privasys: PrivasysGlobal;
    interface Window {
        Privasys: PrivasysGlobal;
    }
}
`;
writeFileSync(out, dts);
console.log(`${out}: ${values.length} classes on the global (${values.join(', ')})`);
