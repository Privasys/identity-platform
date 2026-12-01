// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The holder record library, and the vectors the vaults check their code
 * against. The vectors file is what this library produces from fixed test
 * inputs: set WRITE_HOLDER_VECTORS=1 to write it again after a deliberate
 * change to a form, and send the new file to whoever verifies it.
 */

jest.mock('expo-crypto', () => ({
    getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n))
}));

import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { entropyToMnemonic } from '@/services/bip39';
import {
    applyStatement,
    checkApprovalHead,
    deriveHolderRoot,
    deviceId,
    type DeviceEntry,
    foldRecord,
    holderApprovalText,
    holderId,
    HolderRecordError,
    type HolderStatement,
    holderRootFromEntropy,
    HOLDER_ROOT_INFO,
    mayMoveRoot,
    parseStatement,
    putStatements,
    type RecordState,
    resolveRecord,
    signAsDevice,
    signAsRoot,
    signHolderApproval,
    type SignedStatement,
    stateSummary,
    statementText,
    textHash,
    verifyDeviceSignature,
    verifyRootSignature
} from '@/services/holder-record';
import { bindingText } from '@/services/vault-binding';
import { base64urlToBytes, bytesToBase64url, bytesToHex } from '@/utils/encoding';

const VECTORS_PATH = path.join(__dirname, 'fixtures', 'holder-record-vectors.json');

const utf8 = (s: string) => new TextEncoder().encode(s);
const label = (s: string) => sha256(utf8(`privasys holder-record test ${s}`));
const nodeSha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

interface TestDevice {
    name: string;
    secret: Uint8Array;
    receiveSecret: Uint8Array;
    entry: DeviceEntry;
}

function testDevice(name: string, attestation: string | null = null): TestDevice {
    const secret = label(`device ${name} approval`);
    const receiveSecret = label(`device ${name} receive`);
    const approvalKey = p256.getPublicKey(secret, false);
    return {
        name,
        secret,
        receiveSecret,
        entry: {
            deviceId: deviceId(approvalKey),
            approvalKey: bytesToHex(approvalKey),
            receiveKey: bytesToHex(p256.getPublicKey(receiveSecret, false)),
            attestation
        }
    };
}

/** The native call stand-in: DER ECDSA P-256 over SHA-256 of the bytes. */
const nativeSign = (secret: Uint8Array) => async (msg: Uint8Array) =>
    p256.sign(msg, secret, { format: 'der' });

const PHRASE_0 = entropyToMnemonic(label('phrase 0')).join(' ');
const PHRASE_1 = entropyToMnemonic(label('phrase 1')).join(' ');
const R0 = deriveHolderRoot(PHRASE_0);
const R1 = deriveHolderRoot(PHRASE_1);
const HOLDER = holderId(R0.publicKey);
const A = testDevice('A');
const B = testDevice('B', bytesToBase64url(utf8('test-attestation')));
const C = testDevice('C');
const D = testDevice('D');
const E = testDevice('E');

type Body =
    | { kind: 'add_device'; device: DeviceEntry }
    | { kind: 'remove_device'; deviceId: string }
    | {
          kind: 'move_root';
          newRootPub: string;
          newRootEpoch: number;
          sealed: { deviceId: string; ciphertext: string }[] | null;
      };

async function make(
    state: RecordState,
    body: Body,
    signer: TestDevice | { root: Uint8Array },
    issuedAt: number
): Promise<SignedStatement> {
    const s = {
        holderId: state.holderId,
        seq: state.seq + 1,
        prev: state.head,
        rootEpoch: state.rootEpoch,
        signer: 'root' in signer ? 'root' : signer.entry.deviceId,
        issuedAt,
        ...body
    } as HolderStatement;
    const text = statementText(s);
    const signature =
        'root' in signer
            ? signAsRoot(text, signer.root)
            : await signAsDevice(text, nativeSign(signer.secret));
    return { text, signature };
}

function genesis(devices: TestDevice[], issuedAt = 1764000000): SignedStatement {
    const text = statementText({
        kind: 'genesis',
        holderId: HOLDER,
        seq: 0,
        prev: null,
        rootEpoch: 0,
        signer: 'root',
        issuedAt,
        rootPub: bytesToHex(R0.publicKey),
        devices: devices.map((d) => d.entry).sort((x, y) => (x.deviceId < y.deviceId ? -1 : 1))
    });
    return { text, signature: signAsRoot(text, R0.secretKey) };
}

const SEALED_A = bytesToBase64url(label('sealed epoch secret for A'));

async function chain() {
    const g = genesis([A]);
    const s0 = applyStatement(null, g);
    const addB = await make(s0, { kind: 'add_device', device: B.entry }, A, 1764000100);
    const s1 = applyStatement(s0, addB);
    const removeB = await make(
        s1,
        { kind: 'remove_device', deviceId: B.entry.deviceId },
        A,
        1764000200
    );
    const s2 = applyStatement(s1, removeB);
    const moveRoot = await make(
        s2,
        {
            kind: 'move_root',
            newRootPub: bytesToHex(R1.publicKey),
            newRootEpoch: 1,
            sealed: [{ deviceId: A.entry.deviceId, ciphertext: SEALED_A }]
        },
        A,
        1764000300
    );
    const s3 = applyStatement(s2, moveRoot);
    const addC = await make(
        s3,
        { kind: 'add_device', device: C.entry },
        { root: R1.secretKey },
        1764000400
    );
    const s4 = applyStatement(s3, addC);
    return { g, addB, removeB, moveRoot, addC, states: [s0, s1, s2, s3, s4] };
}

const BINDING = {
    members: ['1'.repeat(64), '2'.repeat(64)],
    op: 'update_policy' as const,
    handle: 'apps.privasys.org/0123456789abcdef0123456789abcdef/data-v2',
    target: '3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b',
    policyVersion: 3,
    nonce: 'AAECAwQFBgcICQoLDA0ODw',
    exp: 1764000600
};

async function buildVectors() {
    const c = await chain();
    const [s0, s1, s2] = c.states as [
        RecordState,
        RecordState,
        RecordState,
        RecordState,
        RecordState
    ];
    const named = {
        genesis: c.g,
        add_device: c.addB,
        remove_device: c.removeB,
        move_root: c.moveRoot,
        add_device_by_new_root: c.addC
    };

    // Forks, all after add_device B.
    const bAddsD = await make(s1, { kind: 'add_device', device: D.entry }, B, 1764000150);
    const aAddsD = await make(s1, { kind: 'add_device', device: D.entry }, A, 1764000150);
    const rootAddsE = await make(
        s1,
        { kind: 'add_device', device: E.entry },
        { root: R0.secretKey },
        1764000500
    );
    const bAddsE = await make(s1, { kind: 'add_device', device: E.entry }, B, 1764000140);
    const fork = (name: string, rule: number, received: [string, SignedStatement][]) => {
        const r = resolveRecord(
            HOLDER,
            received.map(([, s]) => s)
        );
        return {
            name,
            rule,
            received: received.map(([n, s]) => ({
                name: n,
                text: s.text,
                signature: s.signature,
                hash: textHash(s.text)
            })),
            winning_line: r.lineHashes,
            head: r.state?.head
        };
    };
    const forks = [
        fork('a removal voids the removed phone on the other line, though received later', 2, [
            ['genesis', c.g],
            ['add_device B', c.addB],
            ['B adds D', bAddsD],
            ['A removes B', c.removeB]
        ]),
        fork('a root line beats a phone line, though received later', 1, [
            ['genesis', c.g],
            ['add_device B', c.addB],
            ['A adds D', aAddsD],
            ['root adds E', rootAddsE]
        ]),
        fork('no root, no removal: the line received first stands', 3, [
            ['genesis', c.g],
            ['add_device B', c.addB],
            ['A adds D', aAddsD],
            ['B adds E', bAddsE]
        ]),
        fork('no root, no removal: the line received first stands, other order', 3, [
            ['genesis', c.g],
            ['add_device B', c.addB],
            ['B adds E', bAddsE],
            ['A adds D', aAddsD]
        ])
    ];

    // Statements a record refuses.
    const refuse = (name: string, state: RecordState, s: SignedStatement) => {
        let code = 'accepted';
        try {
            applyStatement(state, s);
        } catch (e) {
            code = (e as HolderRecordError).code;
        }
        return { name, after_head: state.head, text: s.text, signature: s.signature, code };
    };
    const tampered = { ...c.addB, text: c.addB.text.replace('1764000100', '1764000101') };
    const refusals = [
        refuse(
            'a removed phone signs',
            s2,
            await make(s2, { kind: 'add_device', device: D.entry }, B, 1764000250)
        ),
        refuse(
            'a phone never enrolled signs',
            s1,
            await make(s1, { kind: 'add_device', device: E.entry }, D, 1764000250)
        ),
        refuse(
            'the old root signs after the root moved',
            c.states[3] as RecordState,
            await make(
                c.states[3] as RecordState,
                { kind: 'add_device', device: D.entry },
                { root: R0.secretKey },
                1764000450
            )
        ),
        refuse('a signature over other text', s0, tampered),
        refuse(
            'a removed phone enrolled again',
            s2,
            await make(s2, { kind: 'add_device', device: B.entry }, A, 1764000250)
        )
    ];

    // A holder approval, standing at the head after the removal.
    const binding = { ...BINDING, holderId: HOLDER, holderHead: s2.head };
    const approvalText = holderApprovalText(binding);
    const approval = await signHolderApproval(0, binding, A.entry.deviceId, nativeSign(A.secret), [
        c.addB,
        c.removeB
    ]);

    const phrase = (words: string, root: typeof R0) => ({
        words,
        root_info: HOLDER_ROOT_INFO,
        root_secret: bytesToHex(root.secretKey),
        root_pub: bytesToHex(root.publicKey),
        holder_id: holderId(root.publicKey)
    });
    const dev = (d: TestDevice) => ({
        approval_secret: bytesToHex(d.secret),
        approval_key: d.entry.approvalKey,
        receive_key: d.entry.receiveKey,
        attestation: d.entry.attestation ?? '-',
        device_id: d.entry.deviceId
    });

    return {
        description:
            'Holder record vectors. Every text is UTF-8, lines joined by \\n, no trailing newline; hashes are hex SHA-256 of the text; root signatures are Ed25519, device signatures DER ECDSA P-256 SHA-256, both base64url. The holder_id is that of phrase_0 for the whole record.',
        phrase_0: phrase(PHRASE_0, R0),
        phrase_1: phrase(PHRASE_1, R1),
        devices: { A: dev(A), B: dev(B), C: dev(C), D: dev(D), E: dev(E) },
        chain: Object.entries(named).map(([name, s], i) => ({
            name,
            text: s.text,
            signature: s.signature,
            hash: textHash(s.text),
            state: stateSummary(c.states[i] as RecordState)
        })),
        forks,
        refusals,
        holder_approval: {
            binding: {
                members: BINDING.members,
                op: BINDING.op,
                handle: BINDING.handle,
                target: BINDING.target,
                policy_version: BINDING.policyVersion,
                approver: HOLDER,
                holder_head: s2.head,
                nonce: BINDING.nonce,
                exp: BINDING.exp
            },
            text: approvalText,
            hash: textHash(approvalText),
            signed_by: 'A',
            approval
        }
    };
}

describe('holder record vectors', () => {
    it('the library reproduces the vectors file exactly', async () => {
        const built = JSON.parse(JSON.stringify(await buildVectors()));
        if (process.env.WRITE_HOLDER_VECTORS === '1') {
            fs.writeFileSync(VECTORS_PATH, JSON.stringify(built, null, 2) + '\n');
        }
        const file = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
        expect(built).toEqual(file);
    });

    it('every signature in the file verifies, and every chain state folds from the file alone', () => {
        const v = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
        const line: SignedStatement[] = [];
        for (const step of v.chain) {
            line.push({ text: step.text, signature: step.signature });
            expect(textHash(step.text)).toBe(step.hash);
            expect(nodeSha(utf8(step.text))).toBe(step.hash);
            expect(stateSummary(foldRecord(line))).toEqual(step.state);
        }
        const a = v.devices.A;
        expect(
            verifyDeviceSignature(
                v.holder_approval.text,
                v.holder_approval.approval.proof.Holder.signature,
                a.approval_key
            )
        ).toBe(true);
        expect(v.holder_approval.approval.proof.Holder.holder_head).toBe(v.chain[2].hash);
    });
});

describe('ids', () => {
    it('hash the domain line then the raw key', () => {
        const key = base64urlToBytes(bytesToBase64url(p256.getPublicKey(A.secret, false)));
        const expectDevice = nodeSha(new Uint8Array([...utf8('privasys-device-v1\n'), ...key]));
        expect(deviceId(key)).toBe(expectDevice);
        const expectHolder = nodeSha(
            new Uint8Array([...utf8('privasys-holder-v1\n'), ...R0.publicKey])
        );
        expect(holderId(R0.publicKey)).toBe(expectHolder);
    });

    it('refuse keys of the wrong form', () => {
        expect(() => deviceId(p256.getPublicKey(A.secret, true))).toThrow();
        expect(() => holderId(new Uint8Array(33))).toThrow();
    });
});

describe('the phrase root', () => {
    it('is a function of the phrase entropy alone, under its own label', () => {
        const entropy = label('phrase 0');
        const seed = hkdf(sha256, entropy, undefined, utf8('privasys-holder-root/v1'), 32);
        expect(bytesToHex(R0.secretKey)).toBe(bytesToHex(seed));
        expect(bytesToHex(R0.publicKey)).toBe(bytesToHex(ed25519.getPublicKey(seed)));
        expect(bytesToHex(holderRootFromEntropy(entropy).publicKey)).toBe(bytesToHex(R0.publicKey));
    });

    it('forgives case and spacing, as the phrase normaliser does', () => {
        const messy = `  ${PHRASE_0.toUpperCase().split(' ').join('   ')} `;
        expect(bytesToHex(deriveHolderRoot(messy).publicKey)).toBe(bytesToHex(R0.publicKey));
        expect(bytesToHex(deriveHolderRoot(PHRASE_0.split(' ')).publicKey)).toBe(
            bytesToHex(R0.publicKey)
        );
    });

    it('never coincides with the backup key of the same entropy', () => {
        const entropy = label('phrase 0');
        const backup = hkdf(sha256, entropy, undefined, utf8('privasys-sovereign/backup/v1'), 32);
        expect(bytesToHex(backup)).not.toBe(bytesToHex(R0.secretKey));
    });

    it('refuses a phrase that does not decode', () => {
        const words = PHRASE_0.split(' ');
        words[0] = words[0] === 'abandon' ? 'ability' : 'abandon';
        expect(() => deriveHolderRoot(words.join(' '))).toThrow(/not a valid 24-word phrase/);
        expect(() => deriveHolderRoot('abandon abandon')).toThrow();
    });

    it('differs for different phrases', () => {
        expect(bytesToHex(R1.publicKey)).not.toBe(bytesToHex(R0.publicKey));
    });
});

describe('statement text', () => {
    it('round-trips every kind exactly', async () => {
        const c = await chain();
        for (const s of [c.g, c.addB, c.removeB, c.moveRoot, c.addC]) {
            expect(statementText(parseStatement(s.text))).toBe(s.text);
            expect(s.text.endsWith('\n')).toBe(false);
        }
    });

    it('is the form, line by line', async () => {
        const c = await chain();
        const lines = c.addB.text.split('\n');
        expect(lines).toEqual([
            'privasys-holder-statement/v1',
            HOLDER,
            '1',
            textHash(c.g.text),
            'add_device',
            '0',
            A.entry.deviceId,
            B.entry.deviceId,
            B.entry.approvalKey,
            B.entry.receiveKey,
            B.entry.attestation,
            '1764000100'
        ]);
        expect(c.g.text.split('\n').slice(3, 11)).toEqual([
            '-',
            'genesis',
            '0',
            'root',
            bytesToHex(R0.publicKey),
            '1',
            `${A.entry.deviceId} ${A.entry.approvalKey} ${A.entry.receiveKey} -`,
            '1764000000'
        ]);
        expect(c.moveRoot.text.split('\n').slice(7)).toEqual([
            bytesToHex(R1.publicKey),
            '1',
            '1',
            `${A.entry.deviceId} ${SEALED_A}`,
            '1764000300'
        ]);
    });

    it('lists genesis devices sorted, and refuses them unsorted', () => {
        const g = parseStatement(genesis([A, B, C]).text);
        if (g.kind !== 'genesis') throw new Error('not a genesis');
        const ids = g.devices.map((d) => d.deviceId);
        expect(ids).toEqual([...ids].sort());
        expect(() => statementText({ ...g, devices: [...g.devices].reverse() })).toThrow(/sorted/);
    });

    it('refuses values the form does not allow', async () => {
        const c = await chain();
        const s = parseStatement(c.addB.text);
        if (s.kind !== 'add_device') throw new Error('not add_device');
        expect(() =>
            statementText({ ...s, device: { ...s.device, attestation: 'a\nb' } })
        ).toThrow();
        expect(() => statementText({ ...s, seq: -1 })).toThrow();
        expect(() => statementText({ ...s, seq: 1.5 })).toThrow();
        expect(() => statementText({ ...s, prev: s.prev!.toUpperCase() })).toThrow();
        expect(() => statementText({ ...s, prev: null })).toThrow();
        expect(() =>
            statementText({ ...s, device: { ...s.device, deviceId: C.entry.deviceId } })
        ).toThrow(/hash of its approval key/);
        expect(() =>
            statementText({ ...s, device: { ...s.device, approvalKey: '04' + '00'.repeat(64) } })
        ).toThrow();
        const m = parseStatement(c.moveRoot.text);
        if (m.kind !== 'move_root') throw new Error('not move_root');
        expect(() => statementText({ ...m, newRootEpoch: 2 })).toThrow(/root_epoch \+ 1/);
        expect(() => statementText({ ...m, sealed: [] })).toThrow();
    });

    it('parses strictly', async () => {
        const c = await chain();
        const t = c.addB.text;
        const bad = [
            t + '\n',
            '\n' + t,
            t.replace(/\n/g, '\r\n'),
            t.replace('\n1\n', '\n01\n'),
            t.replace('add_device', 'add_phone'),
            t.replace(A.entry.deviceId, A.entry.deviceId.toUpperCase()),
            t.replace(B.entry.attestation as string, 'not base64url!'),
            t.split('\n').slice(0, -1).join('\n'),
            t.replace('privasys-holder-statement/v1', 'privasys-holder-statement/v2'),
            c.g.text.replace('\n1\n', '\n2\n'),
            c.removeB.text + '\n1764000201',
            c.moveRoot.text.replace(`\n1\n${A.entry.deviceId}`, `\n2\n${A.entry.deviceId}`),
            c.moveRoot.text.replace(`\n1\n1\n${A.entry.deviceId} ${SEALED_A}`, '\n1\n0'),
            c.g.text.replace('\n0\nroot\n', `\n0\n${A.entry.deviceId}\n`)
        ];
        for (const b of bad) {
            expect(() => parseStatement(b)).toThrow(HolderRecordError);
        }
    });
});

describe('signatures', () => {
    it('verifies the root with Ed25519 over the text bytes', async () => {
        const c = await chain();
        expect(verifyRootSignature(c.g.text, c.g.signature, bytesToHex(R0.publicKey))).toBe(true);
        expect(verifyRootSignature(c.g.text + ' ', c.g.signature, bytesToHex(R0.publicKey))).toBe(
            false
        );
        expect(verifyRootSignature(c.g.text, c.g.signature, bytesToHex(R1.publicKey))).toBe(false);
        expect(verifyRootSignature(c.g.text, 'not+b64u', bytesToHex(R0.publicKey))).toBe(false);
    });

    it('verifies a phone with DER ECDSA P-256 SHA-256, high-S included', async () => {
        const c = await chain();
        expect(verifyDeviceSignature(c.addB.text, c.addB.signature, A.entry.approvalKey)).toBe(
            true
        );
        const sig = p256.Signature.fromBytes(base64urlToBytes(c.addB.signature), 'der');
        const highS = new p256.Signature(sig.r, p256.Point.Fn.ORDER - sig.s);
        expect(highS.hasHighS()).toBe(true);
        expect(
            verifyDeviceSignature(
                c.addB.text,
                bytesToBase64url(highS.toBytes('der')),
                A.entry.approvalKey
            )
        ).toBe(true);
        expect(verifyDeviceSignature(c.addB.text, c.addB.signature, B.entry.approvalKey)).toBe(
            false
        );
        // A compact (non-DER) signature is not the form.
        expect(
            verifyDeviceSignature(
                c.addB.text,
                bytesToBase64url(sig.toBytes('compact')),
                A.entry.approvalKey
            )
        ).toBe(false);
    });
});

describe('record state', () => {
    it('folds the chain: phones in and out, the root moved by a phone, the new root acting', async () => {
        const c = await chain();
        const s = foldRecord([c.g, c.addB, c.removeB, c.moveRoot, c.addC]);
        expect(s.holderId).toBe(HOLDER);
        expect(s.rootPub).toBe(bytesToHex(R1.publicKey));
        expect(s.rootEpoch).toBe(1);
        expect([...s.devices.keys()].sort()).toEqual([A.entry.deviceId, C.entry.deviceId].sort());
        expect(s.removed.has(B.entry.deviceId)).toBe(true);
        expect(s.sealed).toEqual([{ deviceId: A.entry.deviceId, ciphertext: SEALED_A }]);
        expect(s.seq).toBe(4);
        expect(s.head).toBe(textHash(c.addC.text));
        expect(s.devices.get(C.entry.deviceId)?.approvalKey).toBe(C.entry.approvalKey);
    });

    it('lets the root or any enrolled phone move the root, and nobody else', async () => {
        const c = await chain();
        const s2 = c.states[2] as RecordState;
        expect(mayMoveRoot('root', s2)).toBe(true);
        expect(mayMoveRoot(A.entry.deviceId, s2)).toBe(true);
        expect(mayMoveRoot(B.entry.deviceId, s2)).toBe(false);
        const byRoot = await make(
            s2,
            {
                kind: 'move_root',
                newRootPub: bytesToHex(R1.publicKey),
                newRootEpoch: 1,
                sealed: null
            },
            { root: R0.secretKey },
            1764000300
        );
        expect(applyStatement(s2, byRoot).rootPub).toBe(bytesToHex(R1.publicKey));
    });

    const refusedWith = async (state: RecordState, s: SignedStatement, code: string) => {
        expect(() => applyStatement(state, s)).toThrow(HolderRecordError);
        try {
            applyStatement(state, s);
        } catch (e) {
            expect((e as HolderRecordError).code).toBe(code);
        }
    };

    it('refuses what does not follow', async () => {
        const c = await chain();
        const [s0, s1, s2, s3] = c.states as RecordState[];
        await refusedWith(s0!, c.g, 'not-first');
        await refusedWith(
            s2!,
            await make(s2!, { kind: 'add_device', device: D.entry }, B, 1),
            'removed-signer'
        );
        await refusedWith(
            s1!,
            await make(s1!, { kind: 'add_device', device: E.entry }, D, 1),
            'signer-not-allowed'
        );
        await refusedWith(
            s3!,
            await make(s3!, { kind: 'add_device', device: D.entry }, { root: R0.secretKey }, 1),
            'bad-signature'
        );
        await refusedWith(
            s1!,
            await make(s1!, { kind: 'add_device', device: B.entry }, A, 1),
            'already-enrolled'
        );
        await refusedWith(
            s2!,
            await make(s2!, { kind: 'add_device', device: B.entry }, A, 1),
            'removed-device'
        );
        await refusedWith(
            s2!,
            await make(s2!, { kind: 'remove_device', deviceId: B.entry.deviceId }, A, 1),
            'not-enrolled'
        );
        await refusedWith(
            s2!,
            await make(s2!, { kind: 'remove_device', deviceId: C.entry.deviceId }, A, 1),
            'not-enrolled'
        );
        await refusedWith(
            s2!,
            await make(
                s2!,
                {
                    kind: 'move_root',
                    newRootPub: bytesToHex(R1.publicKey),
                    newRootEpoch: 1,
                    sealed: [{ deviceId: B.entry.deviceId, ciphertext: SEALED_A }]
                },
                A,
                1
            ),
            'not-enrolled'
        );
        await refusedWith(
            s2!,
            await make(
                s2!,
                {
                    kind: 'move_root',
                    newRootPub: bytesToHex(R0.publicKey),
                    newRootEpoch: 1,
                    sealed: null
                },
                A,
                1
            ),
            'same-root'
        );
        // Out of sequence: a statement made on s1 presented on s2.
        await refusedWith(
            s2!,
            await make(s1!, { kind: 'add_device', device: D.entry }, A, 1),
            'not-next'
        );
        // At the wrong epoch: made as if the root had not moved.
        await refusedWith(
            s3!,
            await make({ ...s3!, rootEpoch: 0 }, { kind: 'add_device', device: D.entry }, A, 1),
            'wrong-epoch'
        );
        // A signature by one phone claimed for another.
        const forged = await make(s1!, { kind: 'add_device', device: D.entry }, A, 1);
        await refusedWith(
            s1!,
            {
                text: forged.text.replace(`\n${A.entry.deviceId}\n`, `\n${B.entry.deviceId}\n`),
                signature: forged.signature
            },
            'bad-signature'
        );
    });

    it('starts only from a genesis whose root is the holder', () => {
        expect(() => foldRecord([])).toThrow(HolderRecordError);
        const other = deriveHolderRoot(PHRASE_1);
        const text = statementText({
            kind: 'genesis',
            holderId: HOLDER,
            seq: 0,
            prev: null,
            rootEpoch: 0,
            signer: 'root',
            issuedAt: 1,
            rootPub: bytesToHex(other.publicKey),
            devices: []
        });
        expect(() =>
            applyStatement(null, { text, signature: signAsRoot(text, other.secretKey) })
        ).toThrow(/holder_id/);
        const g = genesis([A]);
        expect(() =>
            applyStatement(null, { text: g.text, signature: signAsRoot(g.text, R1.secretKey) })
        ).toThrow(/signed by its root/);
    });
});

describe('conflicts', () => {
    it('resolves each fork in the vectors as recorded', async () => {
        const v = await buildVectors();
        const [rule2, rule1, rule3a, rule3b] = v.forks;
        const c = await chain();
        expect(rule2!.head).toBe(textHash(c.removeB.text));
        expect(rule1!.head).toBe(rule1!.received[3]!.hash);
        expect(rule3a!.head).toBe(rule3a!.received[2]!.hash);
        expect(rule3b!.head).toBe(rule3b!.received[2]!.hash);
        expect(rule3a!.head).not.toBe(rule3b!.head);
    });

    it('between two root lines, takes the earlier issued_at', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        const early = await make(
            s1,
            { kind: 'add_device', device: D.entry },
            { root: R0.secretKey },
            1764000110
        );
        const late = await make(
            s1,
            { kind: 'add_device', device: E.entry },
            { root: R0.secretKey },
            1764000120
        );
        expect(resolveRecord(HOLDER, [c.g, c.addB, late, early]).state?.head).toBe(
            textHash(early.text)
        );
        expect(resolveRecord(HOLDER, [c.g, c.addB, early, late]).state?.head).toBe(
            textHash(early.text)
        );
    });

    it('between root lines at the same instant, takes the lower hash', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        const x = await make(
            s1,
            { kind: 'add_device', device: D.entry },
            { root: R0.secretKey },
            1764000110
        );
        const y = await make(
            s1,
            { kind: 'add_device', device: E.entry },
            { root: R0.secretKey },
            1764000110
        );
        const lower = textHash(x.text) < textHash(y.text) ? x : y;
        expect(resolveRecord(HOLDER, [c.g, c.addB, x, y]).state?.head).toBe(textHash(lower.text));
        expect(resolveRecord(HOLDER, [c.g, c.addB, y, x]).state?.head).toBe(textHash(lower.text));
    });

    it('a root statement anywhere down a line makes it a root line', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        const aAddsD = await make(s1, { kind: 'add_device', device: D.entry }, A, 1764000110);
        const sD = applyStatement(s1, aAddsD);
        const rootAddsE = await make(
            sD,
            { kind: 'add_device', device: E.entry },
            { root: R0.secretKey },
            1764000900
        );
        const r = resolveRecord(HOLDER, [c.g, c.addB, c.removeB, aAddsD, rootAddsE]);
        expect(r.state?.head).toBe(textHash(rootAddsE.text));
    });

    it('voids the statements of a phone added by a voided statement', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        // Line X: B adds D, then D adds E. Line Y: A adds C, and C removes B.
        const bAddsD = await make(s1, { kind: 'add_device', device: D.entry }, B, 1764000110);
        const sX = applyStatement(s1, bAddsD);
        const dAddsE = await make(sX, { kind: 'add_device', device: E.entry }, D, 1764000120);
        const aAddsC = await make(s1, { kind: 'add_device', device: C.entry }, A, 1764000130);
        const sY = applyStatement(s1, aAddsC);
        const cRemovesB = await make(
            sY,
            { kind: 'remove_device', deviceId: B.entry.deviceId },
            C,
            1764000140
        );
        const r = resolveRecord(HOLDER, [c.g, c.addB, bAddsD, dAddsE, aAddsC, cRemovesB]);
        expect(r.state?.head).toBe(textHash(cRemovesB.text));
        expect(r.kept).toHaveLength(6);
    });

    it('falls back to the first received when every line loses to a removal', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        const aRemovesB = await make(
            s1,
            { kind: 'remove_device', deviceId: B.entry.deviceId },
            A,
            1764000110
        );
        const bRemovesA = await make(
            s1,
            { kind: 'remove_device', deviceId: A.entry.deviceId },
            B,
            1764000105
        );
        expect(resolveRecord(HOLDER, [c.g, c.addB, bRemovesA, aRemovesB]).state?.head).toBe(
            textHash(bRemovesA.text)
        );
        expect(resolveRecord(HOLDER, [c.g, c.addB, aRemovesB, bRemovesA]).state?.head).toBe(
            textHash(aRemovesB.text)
        );
    });

    it('refuses statements for another holder, malformed ones and orphans, and counts a repeat once', async () => {
        const c = await chain();
        const orphan = c.addC;
        const r = resolveRecord(HOLDER, [
            c.g,
            c.addB,
            c.addB,
            { text: 'nonsense', signature: '' },
            orphan
        ]);
        expect(r.line).toHaveLength(2);
        expect(r.refused.map((x) => [x.index, x.code])).toEqual([
            [3, 'malformed'],
            [4, 'unknown-prev']
        ]);
        expect(resolveRecord('0'.repeat(64), [c.g]).refused[0]?.code).toBe('wrong-holder');
    });

    it('two geneses: the first received stands and the second is refused, as a vault does', () => {
        const g1 = genesis([A], 1764000000);
        const g2 = genesis([B], 1763999999);
        const r = resolveRecord(HOLDER, [g1, g2]);
        expect(r.state?.head).toBe(textHash(g1.text));
        expect(r.refused).toEqual([expect.objectContaining({ index: 1, code: 'has-genesis' })]);
        expect(putStatements(HOLDER, { holderId: HOLDER, statements: [g1], head: textHash(g1.text) }, [g2]).results[0]).toMatchObject({ outcome: 'refused', code: 'has-genesis' });
    });
});

describe('putting statements on a record', () => {
    it('extends, keeps a losing fork, switches when a line out-ranks, and never goes back', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        const first = putStatements(HOLDER, null, [c.g, c.addB]);
        expect(first.results.map((r) => r.outcome)).toEqual(['extends', 'extends']);

        // B adds D: extends the head.
        const bAddsD = await make(s1, { kind: 'add_device', device: D.entry }, B, 1764000150);
        const second = putStatements(HOLDER, first.record, [bAddsD]);
        expect(second.results[0]?.outcome).toBe('extends');
        expect(second.record.head).toBe(textHash(bAddsD.text));

        // A removes B on a fork: B's line is voided, so the removal out-ranks.
        const third = putStatements(HOLDER, second.record, [c.removeB]);
        expect(third.results[0]?.outcome).toBe('outranks');
        expect(third.record.head).toBe(textHash(c.removeB.text));
        expect(third.record.statements).toHaveLength(4);

        // A second phone line, received later, stays kept and does not move the head.
        const aAddsE = await make(s1, { kind: 'add_device', device: E.entry }, A, 1764000160);
        const fourth = putStatements(HOLDER, third.record, [aAddsE]);
        expect(fourth.results[0]?.outcome).toBe('kept');
        expect(fourth.record.head).toBe(third.record.head);

        // Sending the old head again changes nothing.
        const fifth = putStatements(HOLDER, fourth.record, [c.addB, bAddsD]);
        expect(fifth.results.map((r) => r.outcome)).toEqual(['duplicate', 'duplicate']);
        expect(fifth.record.head).toBe(third.record.head);

        // A statement a removed phone signed is refused, not stored.
        const sixth = putStatements(HOLDER, fifth.record, [
            await make(
                c.states[2] as RecordState,
                { kind: 'add_device', device: C.entry },
                B,
                1764000300
            )
        ]);
        expect(sixth.results[0]).toMatchObject({ outcome: 'refused', code: 'removed-signer' });
        expect(sixth.record.statements).toHaveLength(fifth.record.statements.length);
    });

    it('refuses to start without a genesis, and a record of another holder', async () => {
        const c = await chain();
        expect(() => putStatements(HOLDER, null, [c.addB])).toThrow(/genesis/);
        const r = putStatements(HOLDER, null, [c.g]);
        expect(() => putStatements('0'.repeat(64), r.record, [])).toThrow(/another holder/);
    });

    it('checks the head and phone an approval names', async () => {
        const c = await chain();
        const s1 = c.states[1] as RecordState;
        const bAddsD = await make(s1, { kind: 'add_device', device: D.entry }, B, 1764000150);
        const r = resolveRecord(HOLDER, [c.g, c.addB, bAddsD, c.removeB]);
        expect(() =>
            checkApprovalHead(r, textHash(c.removeB.text), A.entry.deviceId)
        ).not.toThrow();
        expect(() => checkApprovalHead(r, textHash(c.addB.text), A.entry.deviceId)).not.toThrow();
        const code = (head: string, dev: string) => {
            try {
                checkApprovalHead(r, head, dev);
                return 'ok';
            } catch (e) {
                return (e as HolderRecordError).code;
            }
        };
        expect(code(textHash(bAddsD.text), A.entry.deviceId)).toBe('losing-line');
        expect(code(textHash(c.moveRoot.text), A.entry.deviceId)).toBe('unknown-head');
        expect(code(textHash(c.removeB.text), B.entry.deviceId)).toBe('not-enrolled');
        expect(code(textHash(c.removeB.text), D.entry.deviceId)).toBe('not-enrolled');
    });
});

describe('holder approval', () => {
    it('is binding v2 with the holder as approver and the head, built by the binding code', async () => {
        const c = await chain();
        const head = textHash(c.removeB.text);
        const text = holderApprovalText({ ...BINDING, holderId: HOLDER, holderHead: head });
        expect(text).toBe(bindingText({ ...BINDING, approver: HOLDER, holderHead: head }));
        const lines = text.split('\n');
        expect(lines[0]).toBe('privasys-vault-approval/v2');
        expect(lines[8]).toBe(HOLDER);
        expect(lines[9]).toBe(head);
        expect(() =>
            holderApprovalText({ ...BINDING, holderId: 'oidc:0:x', holderHead: head })
        ).toThrow();
        expect(() =>
            holderApprovalText({ ...BINDING, holderId: HOLDER, holderHead: '-' })
        ).toThrow();
    });

    it('builds the proof a request carries, with the signature over the exact text', async () => {
        const c = await chain();
        const b = { ...BINDING, holderId: HOLDER, holderHead: textHash(c.removeB.text) };
        const entry = await signHolderApproval(2, b, A.entry.deviceId, nativeSign(A.secret));
        expect(entry.approver).toEqual({ Approver: 2 });
        const proof = entry.proof.Holder;
        expect(Object.keys(proof).sort()).toEqual([
            'device_id',
            'exp',
            'holder_head',
            'nonce',
            'signature'
        ]);
        expect(proof).toMatchObject({
            device_id: A.entry.deviceId,
            holder_head: b.holderHead,
            nonce: b.nonce,
            exp: b.exp
        });
        expect(
            verifyDeviceSignature(holderApprovalText(b), proof.signature, A.entry.approvalKey)
        ).toBe(true);
        const withTail = await signHolderApproval(0, b, A.entry.deviceId, nativeSign(A.secret), [
            c.removeB
        ]);
        expect(withTail.proof.Holder.statements).toEqual([c.removeB]);
    });
});
