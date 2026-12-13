// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The role-grant card: a person on an app's team gives another member the
 * right to export the app's storage key, and approves it here, with their own
 * passkey.
 *
 * privasys.id's own card, like the vault approvals: nothing goes to an app.
 *
 *  1. pending: the grants waiting on this account's card, read with a session
 *     of the account that grants (the platform identity).
 *  2. begin: privasys.id returns WebAuthn options whose challenge commits to
 *     the grant, the app, the role, the grantee, the granter, a digest of what
 *     the card shows, the decision and the expiry.
 *  3. answer: the signed assertion. Decline is signed the same way.
 *
 * The wallet signs only what it can rebuild: it recomputes the display digest
 * from exactly what the card shows and the challenge from that, checks both
 * against what begin returned, and checks begin names the same grant the card
 * showed. The card's sentence is the wallet's own translation of one fixed
 * meaning, so the English sentence privasys.id commits to must be that one.
 */

import { signBoundApproval } from '@/services/fido2';
import { sha256 } from '@/services/crypto';
import { useAuthStore } from '@/stores/auth';
import { bytesToBase64url, bytesToHex } from '@/utils/encoding';
import { escapeHiddenChars, hasHiddenChars, withoutHiddenChars } from '@/utils/hidden-chars';
import { idLabel } from '@/utils/id-label';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
const IDP_ORIGIN = new URL(IDP_BASE).hostname;

/** Separates this binding from every other digest a wallet passkey signs. */
export const ROLE_GRANT_DOMAIN = 'privasys-role-grant/v1';

/** The one meaning the card can carry; the wallet shows its own translation. */
export const ROLE_GRANT_TEXT = "can export this app's storage key, each time with their own passkey";

export type RoleGrantDecision = 'approve' | 'decline';

/** A grant waiting on this account's card, as GET /pending lists it. */
export interface RoleGrantItem {
    id: string;
    /** The account whose passkey answers: the granter. */
    user_id: string;
    app_id: string;
    app_name: string;
    /** The account id of the person to be granted. */
    grantee: string;
    /** Their name, as the app's team sees them. */
    grantee_name: string;
    /** The first characters of their account id, shown beside the name. */
    grantee_short: string;
    granter: string;
    role: string;
    text: string;
    expires_at: number;
    /**
     * The grantee's fingerprint in this app's team (display v2): base32 of a
     * keyed HMAC privasys.id computes, truncated to 30 bytes: 48 characters,
     * each carrying a full 5 bits. Unlike an account id it
     * cannot be chosen or aimed at, so the card shows it in place of the id.
     */
    account_fp?: string;
    /** privasys.id knows another team member who could be taken for this one. Caution only. */
    lookalike?: boolean;
}

/** What POST /begin returns: the options to sign, and everything they commit to. */
export interface RoleGrantBegin {
    options: {
        publicKey: {
            challenge: string;
            rpId?: string;
            allowCredentials?: Array<{ type: string; id: string }>;
        };
    };
    grant: string;
    user_id: string;
    audience: string;
    app_id: string;
    app_name: string;
    role: string;
    grantee: string;
    grantee_name: string;
    grantee_short: string;
    granter: string;
    text: string;
    display_digest: string;
    decision: string;
    expires_at: number;
    /** Display v2: "v2", and the fingerprint the v2 digest commits to. */
    display?: string;
    account_fp?: string;
}

/** Why privasys.id refused, as the card says it. */
export type RoleGrantRefusal = 'answered' | 'expired' | 'authority_lost' | 'not_on_team' | 'not_found';

export class RoleGrantRefused extends Error {
    constructor(readonly reason: RoleGrantRefusal | 'other', message: string) {
        super(message);
        this.name = 'RoleGrantRefused';
    }
}

/** The wallet would sign something other than what the card shows. */
export class RoleGrantMismatch extends Error {
    constructor(what: string) {
        super(`the approval asks to sign something other than the card shows (${what})`);
        this.name = 'RoleGrantMismatch';
    }
}

const utf8 = (s: string) => new TextEncoder().encode(s);

/** sha256 over what the card shows, hex: the display digest the challenge commits to (version 1, the short id). */
export function displayDigest(appName: string, granteeName: string, granteeShort: string, text: string): string {
    return bytesToHex(sha256(utf8(`${ROLE_GRANT_DOMAIN}/display\n${appName}\n${granteeName}\n${granteeShort}\n${text}`)));
}

/** The display digest, version 2: the full fingerprint in place of the short id. */
export function displayDigestV2(appName: string, granteeName: string, accountFp: string, text: string): string {
    return bytesToHex(sha256(utf8(`${ROLE_GRANT_DOMAIN}/display/v2\n${appName}\n${granteeName}\n${accountFp}\n${text}`)));
}

/** A fingerprint as privasys.id writes it: 48 lowercase base32 characters (30 bytes), no padding. */
const ACCOUNT_FP = /^[a-z2-7]{48}$/;

/** A fingerprint's short form, as privasys.id and the team lists show it. */
export const fpShort = (fp: string): string => `${fp.slice(0, 8)}…${fp.slice(40, 48)}`;

/** The WebAuthn challenge for a begin, base64url: what privasys.id must have asked to be signed. */
export function bindingChallenge(b: RoleGrantBegin, display: string): string {
    const msg = [
        ROLE_GRANT_DOMAIN,
        b.grant,
        b.audience,
        b.app_id,
        b.role,
        b.grantee,
        b.granter,
        display,
        b.decision,
        String(b.expires_at),
    ].join('\n');
    return bytesToBase64url(sha256(utf8(msg)));
}

/** The export role's name for an app on a platform audience. */
export function exporterRole(audience: string, appId: string): string {
    return `${audience}:app:${appId}:exporter`;
}

/** Marks a name shown with its hidden characters written out. */
export const HIDDEN_MARK = '⚠ ';

/**
 * A name as the card shows it (the app's, the person's): as it is, unless it
 * holds a character that is not seen, which could make it read like another
 * name. Then each such character is written out, marked.
 */
export function shownName(name: string): string {
    return hasHiddenChars(name) ? `${HIDDEN_MARK}${escapeHiddenChars(name, '')}` : name;
}

/**
 * How the card names the person: their name, then their fingerprint's short
 * form when privasys.id gives one (display v2: it cannot be chosen, and the
 * team lists show the same), else their account id by both ends. The value
 * shown is the one the signed digest or the challenge commits to.
 */
export function personLine(item: Pick<RoleGrantItem, 'grantee_name' | 'grantee' | 'account_fp'>): string {
    const id = item.account_fp ? fpShort(item.account_fp) : idLabel(item.grantee, 16);
    return `${shownName(item.grantee_name)} · ${id}`;
}

/**
 * The pending grants whose person could be taken for another's: another
 * grant waiting names a different account with the same name, or with an id
 * that starts or ends the same. The card warns on each. (The wallet knows the
 * grants waiting, not the whole team.)
 */
export function lookalikeGrants(items: readonly RoleGrantItem[]): Set<string> {
    const name = (s: string) => withoutHiddenChars(s).trim().toLowerCase();
    // privasys.id, which knows the whole team, marks one too.
    const out = new Set<string>(items.filter((i) => i.lookalike === true).map((i) => i.id));
    for (const a of items) {
        for (const b of items) {
            if (a.grantee === b.grantee) continue;
            const sameName = name(a.grantee_name) !== '' && name(a.grantee_name) === name(b.grantee_name);
            const sameEnds = a.grantee.slice(0, 8) === b.grantee.slice(0, 8) || a.grantee.slice(-8) === b.grantee.slice(-8);
            if (sameName || sameEnds) out.add(a.id);
        }
    }
    return out;
}

/**
 * Whether a pending item can be shown at all: the export role, the fixed
 * sentence, and a short id that is the start of the grantee's account id.
 * Anything else is not a card this wallet knows how to show honestly.
 */
export function showable(item: RoleGrantItem): boolean {
    return (
        item.role === 'export' &&
        item.text === ROLE_GRANT_TEXT &&
        item.grantee_short.length > 0 &&
        item.grantee_short === item.grantee.slice(0, 8) &&
        // A fingerprint, when given, is exactly privasys.id's form.
        (item.account_fp === undefined || (typeof item.account_fp === 'string' && ACCOUNT_FP.test(item.account_fp)))
    );
}

/**
 * Check a begin against the card it was asked from, and return the challenge
 * to sign. Throws RoleGrantMismatch when any shown or committed field differs,
 * when the display digest is not the one rebuilt from the card, or when the
 * challenge is not the one rebuilt from the begin.
 */
export function checkBegin(item: RoleGrantItem, b: RoleGrantBegin, decision: RoleGrantDecision): string {
    const same: [string, unknown, unknown][] = [
        ['grant', b.grant, item.id],
        ['account', b.user_id, item.user_id],
        ['app', b.app_id, item.app_id],
        ['app name', b.app_name, item.app_name],
        ['grantee', b.grantee, item.grantee],
        ['grantee name', b.grantee_name, item.grantee_name],
        ['grantee id', b.grantee_short, item.grantee_short],
        ['granter', b.granter, item.granter],
        ['sentence', b.text, ROLE_GRANT_TEXT],
        ['decision', b.decision, decision],
    ];
    for (const [what, got, want] of same) {
        if (typeof got !== 'string' || got !== want) throw new RoleGrantMismatch(what);
    }
    if (typeof b.audience !== 'string' || !b.audience || b.role !== exporterRole(b.audience, b.app_id)) {
        throw new RoleGrantMismatch('role');
    }
    if (!Number.isInteger(b.expires_at) || b.expires_at > item.expires_at) {
        throw new RoleGrantMismatch('expiry');
    }
    // Display v2 when the card showed a fingerprint: the begin must say v2 and
    // carry the same fingerprint, and never falls back to version 1.
    let display: string;
    if (item.account_fp !== undefined) {
        if (b.display !== 'v2') throw new RoleGrantMismatch('display version');
        if (typeof b.account_fp !== 'string' || !ACCOUNT_FP.test(b.account_fp) || b.account_fp !== item.account_fp) {
            throw new RoleGrantMismatch('fingerprint');
        }
        display = displayDigestV2(item.app_name, item.grantee_name, item.account_fp, ROLE_GRANT_TEXT);
    } else {
        if (b.display !== undefined) throw new RoleGrantMismatch('display version');
        display = displayDigest(item.app_name, item.grantee_name, item.grantee_short, ROLE_GRANT_TEXT);
    }
    if (b.display_digest !== display) throw new RoleGrantMismatch('display');
    const challenge = bindingChallenge(b, display);
    const asked = String(b.options?.publicKey?.challenge ?? '').replace(/=+$/, '');
    if (asked !== challenge) throw new RoleGrantMismatch('challenge');
    return challenge;
}

/**
 * The passkey on this phone that the begin asks for: a platform credential,
 * or the main account's. Undefined when the phone holds none of them.
 */
export function resolveRoleGrantKey(
    b: Pick<RoleGrantBegin, 'options'>,
): { keyAlias: string; credentialId: string; rpId?: string } | undefined {
    const st = useAuthStore.getState();
    for (const c of b.options.publicKey.allowCredentials ?? []) {
        const local = st.getCredentialById(c.id);
        if (local) return { keyAlias: local.keyAlias, credentialId: local.credentialId, rpId: local.serverRpId };
        if (st.privasysId?.credentialId === c.id) {
            return { keyAlias: st.privasysId.keyAlias, credentialId: st.privasysId.credentialId };
        }
    }
    return undefined;
}

async function refusalOf(res: Response): Promise<RoleGrantRefused> {
    const body = (await res.json().catch(() => null)) as { error?: string; reason?: string } | null;
    const known: RoleGrantRefusal[] = ['answered', 'expired', 'authority_lost', 'not_on_team', 'not_found'];
    const reason = known.find((r) => r === body?.reason) ?? 'other';
    return new RoleGrantRefused(reason, body?.error ?? `privasys.id answered ${res.status}`);
}

function auth(session: string): Record<string, string> {
    return { Authorization: `Bearer wallet:${session}`, 'Content-Type': 'application/json' };
}

/** The grants waiting on the session's account. */
export async function listRoleGrants(session: string): Promise<RoleGrantItem[]> {
    const res = await fetch(`${IDP_BASE}/wallet/role-grants/pending`, { headers: auth(session) });
    if (!res.ok) throw await refusalOf(res);
    const body = (await res.json()) as { grants?: RoleGrantItem[] };
    return body.grants ?? [];
}

/**
 * Answer one grant: begin, check, sign (the passkey asks for Face ID, or uses
 * the one just given), answer. Returns the status privasys.id recorded.
 */
export async function answerRoleGrant(
    session: string,
    item: RoleGrantItem,
    decision: RoleGrantDecision,
): Promise<'granted' | 'declined'> {
    const id = encodeURIComponent(item.id);
    const res = await fetch(`${IDP_BASE}/wallet/role-grants/${id}/begin`, {
        method: 'POST',
        headers: auth(session),
        // Display v2 when the card showed a fingerprint.
        body: JSON.stringify(item.account_fp !== undefined ? { decision, display: 'v2' } : { decision }),
    });
    if (!res.ok) throw await refusalOf(res);
    const begin = (await res.json()) as RoleGrantBegin;
    const challenge = checkBegin(item, begin, decision);
    const key = resolveRoleGrantKey(begin);
    if (!key) throw new RoleGrantRefused('other', 'this phone does not hold the passkey for this account');
    const assertion = await signBoundApproval(IDP_ORIGIN, key.keyAlias, key.credentialId, {
        ...begin.options.publicKey,
        challenge,
        rpId: begin.options.publicKey.rpId || key.rpId,
    });
    const done = await fetch(`${IDP_BASE}/wallet/role-grants/${id}/answer`, {
        method: 'POST',
        headers: auth(session),
        body: JSON.stringify({ decision, assertion }),
    });
    if (!done.ok) throw await refusalOf(done);
    const out = (await done.json()) as { status?: string };
    return out.status === 'granted' ? 'granted' : 'declined';
}

/** The screen that lists the grants. */
export const ROLE_GRANTS_ROUTE = '/role-grants';

/** What the holder is told when privasys.id refuses, or the check fails. */
export function refusalKey(e: unknown): string {
    if (e instanceof RoleGrantMismatch) return 'roleGrants.mismatch';
    if (e instanceof RoleGrantRefused) {
        switch (e.reason) {
            case 'answered':
                return 'roleGrants.refusedAnswered';
            case 'expired':
                return 'roleGrants.refusedExpired';
            case 'authority_lost':
                return 'roleGrants.refusedAuthorityLost';
            case 'not_on_team':
                return 'roleGrants.refusedNotOnTeam';
            case 'not_found':
                return 'roleGrants.refusedNotFound';
            case 'other':
                return 'roleGrants.failed';
        }
    }
    return 'roleGrants.failed';
}
