// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Attribute proofs: what the Privasys Attribute Verifier signed about the
 * holder's attributes, kept on the attribute's verification record
 * (stores/profile VerificationRecord).
 *
 * - At import, the provider's raw token goes to the verifier, and each proof it
 *   returns is attached to the attribute with the same key and value.
 * - Proofs sync to the holder's other devices bound to the device that made
 *   them. A device rebinds one to itself only when it is about to disclose it,
 *   inside a sign-in the holder is already confirming: rebinding in the
 *   background would raise a biometric prompt out of nowhere, since the device
 *   key that signs every call asks for one.
 *
 * Failing to reach the verifier never fails an import: it is tried again
 * during the import, and if it still cannot be reached the attribute is kept
 * without a proof, until the provider is linked again.
 */

import { sha256 } from '@/services/crypto';

import { attest, proofMaterial, rejectsProof, reverifiesProof, verifierPastCutOff, type AttestKind, type AttributeProof } from '@/services/attribute-verifier';
import { useProfileStore, type ProfileAttribute, type VerificationRecord } from '@/stores/profile';
import { isDisclosableProof } from '@/services/attribute-verified';
import { oldProofsCheckedAt, retireProofJti, setOldProofsCheckedAt } from '@/services/retired-artefacts';
import { base64urlToBytes, bytesToBase64url } from '@/utils/encoding';
import { verifierDevicePublicKey } from '@/services/wia';



/** The providers the verifier checks a signed ID token for. */
const OIDC_PROVIDERS = new Set(['google', 'microsoft', 'linkedin']);

/** This device's binding: base64url(SHA-256(SEC1 device key)), as the verifier writes it. The device key is the WIA's. */
export async function thisDeviceBinding(): Promise<string> {
    return bytesToBase64url(sha256(base64urlToBytes(await verifierDevicePublicKey())));
}

/** An attribute value as the verifier compares it: strings as they are, objects as JSON. */
function sameValue(proofValue: unknown, value: string): boolean {
    if (typeof proofValue === 'string') return proofValue.trim().toLowerCase() === value.trim().toLowerCase();
    try {
        return JSON.stringify(proofValue) === JSON.stringify(JSON.parse(value));
    } catch {
        return false;
    }
}

/**
 * The material a provider link returns, as the verifier takes it: the signed ID
 * token for an OIDC provider, GitHub's access token. Used once, for the proof,
 * and never kept. Null when there is nothing to check.
 */
export function linkMaterial(
    provider: string,
    idToken?: string,
    accessToken?: string,
): { kind: AttestKind; data: Record<string, unknown> } | null {
    if (OIDC_PROVIDERS.has(provider) && idToken) return { kind: 'oidc_id_token', data: { provider, id_token: idToken } };
    if (provider === 'github' && accessToken) return { kind: 'github', data: { access_token: accessToken } };
    return null;
}

/**
 * Attempts at the verifier during an import. The provider's token is the
 * only material, kept for this import alone and fresh for ten minutes at the
 * verifier, so a verifier that is briefly unavailable is tried again now:
 * later, only linking the provider again gets a proof.
 */
const IMPORT_ATTEMPTS = 3;

/**
 * Have the verifier check a provider link's material and attach each proof it
 * signs to the matching attribute (same key, same value). Returns how many
 * attributes got a proof; 0 when the verifier could not be reached.
 */
export async function attachLinkProofs(
    attributes: ProfileAttribute[],
    material: { kind: AttestKind; data: Record<string, unknown> },
    salt: string,
    displayName: string,
): Promise<number> {
    let proofs: AttributeProof[];
    try {
        proofs = await attest(material.kind, material.data, salt, { attempts: IMPORT_ATTEMPTS });
    } catch (e: any) {
        console.warn('[attribute-proofs] the verifier did not check this link:', e?.message ?? e);
        return 0;
    }
    const device = await thisDeviceBinding();
    const now = Math.floor(Date.now() / 1000);
    let attached = 0;
    for (const p of proofs) {
        const attr = attributes.find((a) => a.key === p.attr && sameValue(p.value, a.value));
        if (!attr) continue;
        const record: VerificationRecord = {
            verifier: p.source,
            verifierDisplayName: displayName,
            method: 'oidc_claim',
            // Only a proven value is verified for apps; an observed one (what
            // a provider's API said, unsigned) is shown to the holder only.
            assurance: p.method === 'proven' ? 'provider' : 'none',
            verifiedAt: now,
            proof: p.proof,
            proofDevice: device,
            proofSalt: salt,
        };
        // The proof replaces the provider's bare claim for the same verifier.
        attr.verifications = [...(attr.verifications ?? []).filter((v) => v.verifier !== p.source || v.proof), record];
        attached++;
    }
    return attached;
}

/** The record holding a proof for this attribute value, if any. */
export function proofRecordFor(key: string, value: string): VerificationRecord | undefined {
    const profile = useProfileStore.getState().profile;
    const attr = profile?.attributes.find((a) => a.key === key && a.value.toLowerCase() === value.toLowerCase());
    return attr?.verifications?.find(isDisclosableProof);
}

/**
 * The proof, bound to this device: rebound through the verifier first when it
 * was made on another of the holder's devices, and the rebound proof kept.
 */
async function proofForThisDevice(key: string, value: string, record: VerificationRecord): Promise<string> {
    const device = await thisDeviceBinding();
    if (record.proofDevice === device) return record.proof!;
    if (!record.proofSalt) throw new Error('attribute proof: no salt to rebind with');
    const [rebound] = await attest('proof', { proof: proofMaterial(record.proof!) }, record.proofSalt);
    if (!rebound) throw new Error('attribute proof: the verifier did not rebind it');
    const store = useProfileStore.getState();
    const attr = store.profile?.attributes.find((a) => a.key === key && a.value.toLowerCase() === value.toLowerCase());
    if (attr) {
        store.updateAttributeValue(key, attr.value, {
            verifications: (attr.verifications ?? []).map((v) =>
                v.proof === record.proof ? { ...v, proof: rebound.proof, proofDevice: device } : v,
            ),
        });
    }
    return rebound.proof;
}

/**
 * The source check for `key` = `value` as a credential request sends it: the
 * verifier's dual-signed proof object, bound to this device. Null when the
 * wallet holds none in the form signed since the verifier's cut-off, or it
 * could not be had. A check made on another of the holder's devices is
 * rebound first; the verifier's answer is itself a new source proof, which
 * starts a pool fill by itself (credential-pool), so 'rebound' is returned and
 * the caller waits for that fill instead of starting another.
 */
export async function sourceProofFor(key: string, value: string): Promise<unknown | 'rebound' | null> {
    const record = proofRecordFor(key, value);
    if (!record?.proof || isOldFormProof(record)) {
        console.warn(`[attribute-proofs] no source check for ${key} in the current form`);
        return null;
    }
    try {
        if (record.proofDevice !== (await thisDeviceBinding())) {
            await proofForThisDevice(key, value, record);
            return 'rebound';
        }
        return JSON.parse(record.proof);
    } catch (e: any) {
        if (reverifiesProof(e)) {
            // The verifier no longer takes this proof. Not a failure for the
            // holder: the proof goes, so the detail shows as not verified and
            // offers its usual check again.
            retireProof(key, value, record.proof);
            console.warn(`[attribute-proofs] ${key}: the verifier asks for it to be verified again; the old proof is dropped`);
            return null;
        }
        if (rejectsProof(e)) {
            // The verifier will never take this proof (a proof signed by
            // another verifier's key): it goes the same way, and the detail
            // offers its usual check, rather than failing at every sign-in.
            retireProof(key, value, record.proof);
            console.warn(`[attribute-proofs] ${key}: the verifier refused the proof for good; it is dropped`);
            return null;
        }
        console.warn(`[attribute-proofs] ${key}: the source check could not be used:`, e?.message ?? e);
        return null;
    }
}

/** A verifier proof in the form signed before the verifier's cut-off: a
 *  compact JWS, where a proof since is the dual-signed JSON object. */
export function isOldFormProof(v: VerificationRecord): boolean {
    return isDisclosableProof(v) && !v.proof!.startsWith('{');
}

/** Before the cut-off, the verifier is asked again at most this often. */
const OLD_PROOFS_CHECK_EVERY_MS = 24 * 60 * 60 * 1000;

/**
 * Drop the proofs signed before the verifier's cut-off, once it has passed:
 * they no longer rebind and no credentials are issued from them. Each such
 * detail then shows as not verified and offers its usual check, which gives a
 * proof in the new form. Before the cut-off nothing is dropped, since a check
 * would only give an old-form proof again. The ID check's details are not
 * verifier proofs and are never touched. Returns how many were dropped.
 */
export async function dropOldFormProofs(): Promise<number> {
    const old = () =>
        (useProfileStore.getState().profile?.attributes ?? []).flatMap((a) =>
            (a.verifications ?? []).filter(isOldFormProof).map((v) => ({ key: a.key, value: a.value, proof: v.proof! })),
        );
    if (old().length === 0) return 0;
    if (Date.now() - (await oldProofsCheckedAt()) < OLD_PROOFS_CHECK_EVERY_MS) return 0;
    const past = await verifierPastCutOff();
    if (past === null) return 0;
    await setOldProofsCheckedAt(Date.now());
    if (!past) return 0;
    // Read again: the profile may have changed while the verifier was asked.
    const found = old();
    for (const p of found) retireProof(p.key, p.value, p.proof);
    console.log(`[attribute-proofs] ${found.length} proofs from before the verifier's cut-off dropped; those details can be checked again`);
    return found.length;
}

/** Drop one proof from an attribute's verification records. */
function retireProof(key: string, value: string, proof: string): void {
    // Remembered, so a copy from another phone or a backup is removed again.
    void retireProofJti(proof).catch((e) => console.warn('[attribute-proofs] could not remember the dropped proof', e));
    const store = useProfileStore.getState();
    const attr = store.profile?.attributes.find((a) => a.key === key && a.value.toLowerCase() === value.toLowerCase());
    if (!attr) return;
    store.updateAttributeValue(key, attr.value, {
        verifications: (attr.verifications ?? []).filter((v) => v.proof !== proof),
    });
}

const SOURCE_NAMES: Record<string, string> = {
    google: 'Google',
    microsoft: 'Microsoft',
    linkedin: 'LinkedIn',
    github: 'GitHub',
};

/** A verifier source's name for people: a known provider, or an OIDC issuer's host. */
function sourceName(source: string): string {
    if (SOURCE_NAMES[source]) return SOURCE_NAMES[source];
    if (source.startsWith('oidc:')) {
        try {
            return new URL(source.slice(5)).host;
        } catch {
            return source.slice(5);
        }
    }
    return source;
}

/**
 * Who proved a value, for the line under it: the proof's source when it has
 * one ("Verified by Google", "Verified by email code", the card's bank).
 * Undefined when nothing proved it, so the screen falls back to where the
 * value came from. The card's bank, which needs the card's label, is the
 * caller's.
 */
export function provedBy(
    attr: ProfileAttribute,
    t: (key: string, opts?: Record<string, unknown>) => string,
): { kind: 'card' } | { kind: 'text'; text: string } | undefined {
    const rec = attr.verifications?.find((v) => v.proof);
    if (!rec) return undefined;
    if (rec.verifier === 'card_bank') return { kind: 'card' };
    if (rec.verifier === 'privasys_mail') return { kind: 'text', text: t('personalData.verifiedByMail') };
    if (rec.assurance !== 'provider') return { kind: 'text', text: t('personalData.fromProviderAccount', { provider: sourceName(rec.verifier) }) };
    return { kind: 'text', text: t('personalData.verifiedByProvider', { provider: sourceName(rec.verifier) }) };
}
