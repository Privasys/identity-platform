// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Which platform a key renewal's vaults are on, from what the hardware says.
 *
 * A vault build has its token audience compiled in: the production build
 * (mrenclave.txt) accepts only privasys-platform, the dev build
 * (mrenclave.dev.txt) only privasys-platform-test. So a renewal onto a dev
 * build may be approved only for a group already on the test platform, and a
 * renewal onto a production build only for a production group. The other way
 * round would move a production key onto the test platform, or strand a test
 * key on a build nobody can use.
 *
 * Nothing the host or the relay says decides it: vault hosts are addresses
 * both platforms share, and a vault's identity reaches the wallet through
 * privasys.id. So a group is on the test platform only when every current
 * member's identity quote is confirmed by the attestation servers (native
 * verifyQuote), commits to that member's id and billing id, carries a
 * published dev build, and that billing id is the test platform's. A member id
 * is the hash of a key made inside the enclave, so a dev enclave cannot quote
 * for a production member.
 *
 * Unverified identities can only refuse: a production target is refused when
 * any member's billing id says the test platform, and is otherwise checked as
 * before. Nothing is accepted on an unverified billing id.
 */

import { RaTlsError, verifyQuote } from '../../modules/native-ratls/src/index';
import { sha256 } from '@/services/crypto';
import { bytesToHex } from '@/utils/encoding';

import { getAttestationServerToken } from './app-attest';
import { checkIdentity, type VaultIdentity } from './vault-identity';
import { devVaultReleaseFor } from './vault-reshare';

/** The vaults' issuer and the two platforms' audiences: constants, never read from the platforms list. */
export const VAULT_ISSUER = 'https://privasys.id';
export const PROD_AUDIENCE = 'privasys-platform';
export const TEST_AUDIENCE = 'privasys-platform-test';

/** A vault's implicit billing id (enclave-os-vault v2.rs implicit_billing_id). */
export function implicitBillingId(audience: string): string {
    return bytesToHex(sha256(new TextEncoder().encode(`privasys-billing-implicit-v0\n${VAULT_ISSUER}\n${audience}`)));
}

/** Whether any of these (unverified) billing ids says the test platform: grounds to refuse a production target. */
export function claimsTestPlatform(billingIds: readonly string[]): boolean {
    const test = implicitBillingId(TEST_AUDIENCE);
    return billingIds.some((b) => b === test);
}

/** Whether a group is on the test platform. */
export type DevGroupCheck =
    /** Every member verified: a published dev build, the test platform's billing id. */
    | { kind: 'ok' }
    /** A member is not a verified test-platform vault. */
    | { kind: 'refused' }
    /** The quotes could not be checked (no attestation token, servers or GitHub unreachable). */
    | { kind: 'unreachable' };

function reportDataFor(memberId: string, billingId: string): string {
    return bytesToHex(sha256(new TextEncoder().encode(`privasys-vault-identity-v1\n${memberId}\n${billingId}`)));
}

/** A refusal kind that means the check could not be made, not that it failed. */
function couldNotCheck(e: unknown): boolean {
    if (e instanceof RaTlsError) return e.kind === 'as_unreachable' || e.kind === 'device_unattested';
    return true; // a network or storage failure: no answer
}

/**
 * Check that every current member of a group is a verified test-platform
 * vault. `members` are the member ids the approval binds; `identities` are
 * those relayed with it.
 */
export async function verifyDevGroup(
    members: readonly string[],
    identities: readonly VaultIdentity[] | undefined,
): Promise<DevGroupCheck> {
    if (members.length === 0 || !Array.isArray(identities)) return { kind: 'refused' };
    const testBilling = implicitBillingId(TEST_AUDIENCE);
    const byId = new Map(identities.map((id) => [id?.member_id, id] as const));
    const checks: Array<{ id: VaultIdentity; build: string }> = [];
    for (const m of members) {
        const id = byId.get(m);
        const build = id ? checkIdentity(id) : null;
        if (!id || !build || id.billing_id !== testBilling) return { kind: 'refused' };
        checks.push({ id, build });
    }
    const token = await getAttestationServerToken();
    if (!token) {
        console.warn('[vault-dev-check] could not check: no attestation server token on this phone');
        return { kind: 'unreachable' };
    }
    let unreachable = false;
    for (const { id, build } of checks) {
        try {
            const verdict = await verifyQuote(id.quote_b64, token, build);
            if (verdict.mrenclave !== build) return { kind: 'refused' };
            if (verdict.report_data.slice(0, 64) !== reportDataFor(id.member_id, id.billing_id)) return { kind: 'refused' };
            if (!(await devVaultReleaseFor(build))) return { kind: 'refused' };
        } catch (e) {
            if (!couldNotCheck(e)) return { kind: 'refused' };
            const kind = e instanceof RaTlsError ? e.kind ?? 'unknown' : 'network or storage';
            console.warn(`[vault-dev-check] could not check a member's quote: ${kind}`);
            unreachable = true;
        }
    }
    return unreachable ? { kind: 'unreachable' } : { kind: 'ok' };
}
