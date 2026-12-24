import { egressOf, EgressProfileMismatch, profileBindingDigest, promoteEgress } from '../services/vault-egress';

const A = 'a'.repeat(96), B = 'b'.repeat(96), D = 'd'.repeat(96), C = 'c'.repeat(64);
const hexOf = (s: string) => Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, '0')).join('');
const FACT = hexOf(`proxy-only sha256:${'0'.repeat(64)}`);
const WORKLOAD = { oid: '1.3.6.1.4.1.65230.4.2', value: C };
const EGRESS = { oid: '1.3.6.1.4.1.65230.5.3', value: FACT };

const tdx = (oids: unknown[]) => ({
    name: 'app:x / TDX',
    measurements: [{ Tdx: { mrtd: A, rtmr1: B, rtmr2: D } }],
    attestation_servers: [],
    required_oids: oids,
});
const confined = tdx([WORKLOAD, EGRESS]);
const open = tdx([WORKLOAD]);
// Computed with sha256sum over the sorted lines, independently of this code.
const CONFINED_DIGEST = '25a663e5b83c1fba83c8ac1609457063e1b776ca05dbced9c9a7d2002e92a594';
const OPEN_DIGEST = 'e0da48be89d7c154745250320c2928dda24aa9935a6945d3e5f4957d5dd5b9f7';

describe('profileBindingDigest', () => {
    it('matches the vault rule', () => {
        expect(profileBindingDigest(confined)).toBe(CONFINED_DIGEST);
        expect(profileBindingDigest(open)).toBe(OPEN_DIGEST);
    });
    it('reads the principal form and upper-case values alike', () => {
        const upper = tdx([{ ...WORKLOAD, value: C.toUpperCase() }, EGRESS]);
        expect(profileBindingDigest({ Tee: upper })).toBe(CONFINED_DIGEST);
    });
    it('refuses shapes the vault would not hold', () => {
        expect(profileBindingDigest({ measurements: [{ Snp: 'x' }] })).toBeNull();
        expect(profileBindingDigest({ measurements: [{ Mrenclave: 'é' }] })).toBeNull();
        expect(profileBindingDigest({ required_oids: [] })).toBeNull();
        expect(profileBindingDigest(null)).toBeNull();
    });
});

describe('egressOf', () => {
    it('reads proxy only, open and anything else', () => {
        expect(egressOf(confined)).toBe('proxy-only');
        expect(egressOf(open)).toBe('open');
        expect(egressOf(tdx([{ ...EGRESS, value: hexOf('open') }]))).toBe('unrecognised');
        expect(egressOf(tdx([{ ...EGRESS, value: 'zz' }]))).toBe('unrecognised');
        expect(egressOf(tdx([EGRESS, EGRESS]))).toBe('unrecognised');
        // Never read as proxy only without the full fact.
        expect(egressOf(tdx([{ ...EGRESS, value: hexOf('proxy-only') }]))).toBe('unrecognised');
    });
});

describe('promoteEgress', () => {
    it('binds the line to the digest the approval signs', () => {
        expect(promoteEgress(CONFINED_DIGEST, confined, [])).toEqual({ mode: 'proxy-only', drops: false });
        expect(() => promoteEgress(CONFINED_DIGEST, open, [])).toThrow(EgressProfileMismatch);
        expect(() => promoteEgress(OPEN_DIGEST, { measurements: 'x' }, [])).toThrow(EgressProfileMismatch);
    });
    it('warns when a live profile is confined and the new one is not', () => {
        expect(promoteEgress(OPEN_DIGEST, open, [{ Tee: confined }])).toEqual({ mode: 'open', drops: true });
        expect(promoteEgress(OPEN_DIGEST, open, [open])).toEqual({ mode: 'open', drops: false });
        expect(promoteEgress(CONFINED_DIGEST, confined, [confined])).toEqual({ mode: 'proxy-only', drops: false });
    });
    it('adds nothing when the current profiles are missing or unreadable', () => {
        expect(promoteEgress(OPEN_DIGEST, open, undefined)).toEqual({ mode: 'open', drops: false });
        expect(promoteEgress(OPEN_DIGEST, open, 'junk')).toEqual({ mode: 'open', drops: false });
        expect(promoteEgress(OPEN_DIGEST, open, [null, 3])).toEqual({ mode: 'open', drops: false });
    });
    it('reads both as JSON text, as the approval context carries them', () => {
        expect(promoteEgress(OPEN_DIGEST, JSON.stringify(open), JSON.stringify([{ Tee: confined }]))).toEqual({ mode: 'open', drops: true });
        expect(() => promoteEgress(OPEN_DIGEST, '{not json', '[]')).toThrow(EgressProfileMismatch);
        expect(promoteEgress(OPEN_DIGEST, JSON.stringify(open), '[oops')).toEqual({ mode: 'open', drops: false });
    });
    it('is not recognised without a target profile', () => {
        expect(promoteEgress(OPEN_DIGEST, undefined, [confined])).toEqual({ mode: 'unrecognised', drops: false });
    });
});

describe('shownEgress', () => {
    const { shownEgress } = require('@/services/vault-egress');
    it('leaves a plain open line off a host key', () => {
        expect(shownEgress({ mode: 'open', drops: false }, true)).toBeNull();
    });
    it('still shows anything that warns on a host key', () => {
        expect(shownEgress({ mode: 'open', drops: true }, true)).toEqual({ mode: 'open', drops: true });
        expect(shownEgress({ mode: 'unrecognised', drops: false }, true)).toEqual({ mode: 'unrecognised', drops: false });
        expect(shownEgress({ mode: 'proxy-only', drops: false }, true)).toEqual({ mode: 'proxy-only', drops: false });
    });
    it('shows every line on an app key', () => {
        expect(shownEgress({ mode: 'open', drops: false }, false)).toEqual({ mode: 'open', drops: false });
    });
    it('shows nothing when there is no promote', () => {
        expect(shownEgress(undefined, false)).toBeNull();
    });
});
