// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Whether the version a promote lets use a key is held to its network rules.
 *
 * A container app can run "proxy only": the runtime lets it reach the network
 * only through its egress proxy, and attests that at OID 1.3.6.1.4.1.65230.5.3
 * ("proxy-only sha256:<hex>", stored hex-encoded in the key's profile). A
 * promote binds the pending profile's digest (profile_binding_digest), so the
 * profile the initiator relays is recomputed here and refused when it is not
 * the one the passkey would sign: the new version's line is bound.
 *
 * The key's current profiles are relayed too, but bound by nothing. They are
 * read only to ADD a warning when the new version drops a confinement a live
 * one has; they never make the card say less, or anything reassuring
 * (Security's conditions for this card, 2026-12-18).
 */

import { sha256 } from '@/services/crypto';
import { bytesToHex as hex, hexToBytesOrNull } from '@/utils/encoding';

export const EGRESS_OID = '1.3.6.1.4.1.65230.5.3';

/** The new version's network line: confined to its proxy, open, or a value this wallet does not know. */
export type EgressMode = 'proxy-only' | 'open' | 'unrecognised';

export interface PromoteEgress {
    mode: EgressMode;
    /** A live profile of the key is proxy only and the new version is not. Advisory: it only adds a warning. */
    drops: boolean;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const ASCII = /^[\x20-\x7e]*$/;
const PROXY_ONLY = /^proxy-only sha256:[0-9a-f]{64}$/;

/** A relayed profile, unwrapped from the vault's {"Tee": …} principal form. */
function profileOf(v: unknown): Record<string, unknown> | null {
    const p = isObject(v) && isObject(v.Tee) ? v.Tee : v;
    return isObject(p) ? p : null;
}

function text(v: unknown): string | null {
    return typeof v === 'string' && ASCII.test(v) ? v : null;
}

/**
 * The vault's profile_binding_digest (enclave-os-vault policy.rs): one line per
 * measurement, required OID and allowed platform, lowercased, sorted, joined
 * with "\n", SHA-256, hex. Null for a shape the vault would not hold.
 */
export function profileBindingDigest(profile: unknown): string | null {
    const p = profileOf(profile);
    if (!p || !Array.isArray(p.measurements)) return null;
    const parts: string[] = [];
    for (const m of p.measurements) {
        if (!isObject(m)) return null;
        const keys = Object.keys(m);
        if (keys.length !== 1) return null;
        if (keys[0] === 'Mrenclave') {
            const v = text(m.Mrenclave);
            if (v === null) return null;
            parts.push(`mrenclave:${v.toLowerCase()}`);
        } else if (keys[0] === 'Tdx' && isObject(m.Tdx)) {
            const mrtd = text(m.Tdx.mrtd), r1 = text(m.Tdx.rtmr1), r2 = text(m.Tdx.rtmr2);
            if (mrtd === null || r1 === null || r2 === null) return null;
            parts.push(`mrtd:${mrtd.toLowerCase()}`, `rtmr1:${r1.toLowerCase()}`, `rtmr2:${r2.toLowerCase()}`);
        } else {
            return null;
        }
    }
    const oids = p.required_oids ?? [];
    if (!Array.isArray(oids)) return null;
    for (const o of oids) {
        const oid = isObject(o) ? text(o.oid) : null;
        const value = isObject(o) ? text(o.value) : null;
        if (oid === null || value === null) return null;
        parts.push(`oid:${oid}=${value.toLowerCase()}`);
    }
    const platforms = p.allowed_platform_ids ?? [];
    if (!Array.isArray(platforms)) return null;
    for (const id of platforms) {
        const v = text(id);
        if (v === null) return null;
        parts.push(`platform:${v.toLowerCase()}`);
    }
    // Every part is printable ASCII, so this order is the vault's byte order.
    parts.sort();
    return hex(sha256(new TextEncoder().encode(parts.join('\n'))));
}

/** What a profile says about the network, with its proxy's digest (64 hex) when it is proxy only. */
export interface EgressFact {
    mode: EgressMode;
    proxy?: string;
}

/** What a profile says about the network: no 5.3 is open; one proxy-only fact is proxy only; anything else is not recognised. */
export function egressFactOf(profile: unknown): EgressFact {
    const p = profileOf(profile);
    const oids = p && Array.isArray(p.required_oids) ? p.required_oids : [];
    const facts = oids.filter((o) => isObject(o) && o.oid === EGRESS_OID);
    if (facts.length === 0) return { mode: 'open' };
    if (facts.length > 1) return { mode: 'unrecognised' };
    const value = (facts[0] as Record<string, unknown>).value;
    const bytes = typeof value === 'string' ? hexToBytesOrNull(value) : null;
    if (!bytes) return { mode: 'unrecognised' };
    let fact: string;
    try {
        fact = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
        return { mode: 'unrecognised' };
    }
    return PROXY_ONLY.test(fact) ? { mode: 'proxy-only', proxy: fact.slice('proxy-only sha256:'.length) } : { mode: 'unrecognised' };
}

/**
 * The network line to show, or null for none. A host's own data key is held
 * by the host, not by a container app, so network rules say nothing about it:
 * a plain "open" line there is left off. Anything that warns still shows, on
 * a host as anywhere else: this only ever takes away the line that says
 * nothing.
 */
export function shownEgress(egress: PromoteEgress | null | undefined, hostKey: boolean): PromoteEgress | null {
    if (!egress) return null;
    if (hostKey && egress.mode === 'open' && !egress.drops) return null;
    return egress;
}

export function egressOf(profile: unknown): EgressMode {
    return egressFactOf(profile).mode;
}

/** The approval context is text to text, so a profile arrives as JSON text; an object is taken as it is. */
function parsed(v: unknown): unknown {
    if (typeof v !== 'string') return v;
    try {
        return JSON.parse(v);
    } catch {
        return undefined;
    }
}

/** A promote's target profile does not hash to what the approval binds. */
export class EgressProfileMismatch extends Error {
    constructor() {
        super('promote target profile does not match the bound digest');
        this.name = 'EgressProfileMismatch';
    }
}

/**
 * A promote's network line. Without a relayed target profile it is not
 * recognised (shown as a warning, never as open). A target that does not hash
 * to the bound digest throws: the approval is refused. Current profiles that
 * are missing or unreadable add nothing.
 */
export function promoteEgress(boundDigest: string, targetSent: unknown, currentsSent: unknown): PromoteEgress {
    if (targetSent === undefined || targetSent === null || targetSent === '') return { mode: 'unrecognised', drops: false };
    const target = parsed(targetSent);
    const currents = parsed(currentsSent);
    const digest = profileBindingDigest(target);
    if (digest === null || digest !== boundDigest.toLowerCase()) throw new EgressProfileMismatch();
    const mode = egressOf(target);
    const live = Array.isArray(currents) ? currents : [];
    const drops = mode !== 'proxy-only' && live.some((c) => profileOf(c) !== null && egressOf(c) === 'proxy-only');
    return { mode, drops };
}
