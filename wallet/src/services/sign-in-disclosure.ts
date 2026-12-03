// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The attribute values a sign-in sends, and their delivery to privasys.id.
 *
 * resolveRequestedAttributes turns the consent-approved set into the values
 * that leave the wallet (raw, a disclosure token, or the presence proof).
 * patchSessionAttributes delivers them, with the email's proof, on the IdP's
 * auth code; patchSessionAttributesFirst bounds how long that may hold the
 * relay.
 */

import { disclosureFor } from '@/services/attribute-proofs';
import {
    selfAssertedValue,
    ATTRIBUTE_MAP,
    getProfileValue,
    govValueKey,
    isDerived,
    disclosesAsToken,
} from '@/services/attributes';
import { getDeviceAttribute } from '@/services/device-attributes';
import { deriveAppSub } from '@/services/did';
import { discloseAttribute, provePresence, voucherForAttribute } from '@/services/kyc';
import { IDP_URL, isIdpHost } from '@/services/idp-host';
import { disclosureRpId } from '@/services/voucher-rp';
import type { UserProfile } from '@/stores/profile';
import { assuranceFor, PRESENCE_KEY } from '@/services/sign-in-attributes';
import type { QRPayload } from '@/services/sign-in-payload';

/**
 * Resolve the values for what the app requested via `requestedAttributes`.
 * Returns undefined if nothing was requested, the profile is empty, or
 * nothing resolved.
 */
export async function resolveRequestedAttributes(
    payload: QRPayload,
    profile: UserProfile | null,
    approved?: Set<string> | null,
    selfieBase64?: string | null,
    /** The subject this site knows the holder by, from the sign-in. */
    subject?: string,
): Promise<Record<string, string> | undefined> {
    const requested = payload.requestedAttributes;
    if (!requested?.length || !profile) return undefined;

    const attrs: Record<string, string> = {};

    for (const attr of requested) {
        if (attr === 'sub') {
            if (subject) {
                attrs.sub = subject;
            } else if (profile.pairwiseSeed) {
                // No sign-in subject (an attribute step-up): derive per site,
                // never per shared relying party, so two sites cannot match it.
                try { attrs.sub = await deriveAppSub(profile.pairwiseSeed, payload.clientId || payload.rpId); } catch {}
            }
            continue;
        }
        // Consent gate: only attributes the holder approved on the consent
        // screen (or via standing consent) leave the wallet. `sub` is exempt:
        // it IS the sign-in.
        if (approved && !approved.has(attr)) continue;
        if (attr === PRESENCE_KEY) {
            // Fresh-presence ceremony: the selfie captured in THIS flow is
            // matched in-enclave against the committed document portrait.
            // No selfie (the holder skipped) means the attribute is omitted;
            // the relying party applies its own policy to the absence.
            //
            // A FAILED live check (a wrong face, say) is not an exception: the
            // verifier answers with a SIGNED failure receipt (value:false,
            // failure.retryable). So the token below may be an affirmation OR
            // a charged failure receipt; either way it is the truthful,
            // RP-auditable result and is delivered as-is. The caller inspects
            // it via presenceOutcome() to drive honest wallet UX. The catch
            // only covers a transport/enclave error (the ceremony did not
            // run), and then presence is genuinely omitted.
            if (!selfieBase64) continue;
            try {
                attrs[attr] = await provePresence(
                    disclosureRpId(payload.rpId, voucherForAttribute(PRESENCE_KEY, payload.disclosureVouchers)),
                    selfieBase64,
                    payload.nonce ?? payload.sessionId,
                    voucherForAttribute(PRESENCE_KEY, payload.disclosureVouchers),
                    subject,
                );
            } catch (e: any) {
                // The ceremony could not run (transport/enclave error): never
                // fake presence; omit it and let the RP see the absence.
                console.warn(`[CONNECT] presence proof failed to run: ${e?.message}`);
            }
            continue;
        }
        const gov = assuranceFor(attr, payload.attributeRequirements) === 'gov';
        // A derived insight has no stored value at all (the enclave computes it
        // from the receipt), so its absence must not route this to the
        // self-asserted branch.
        const govKey = gov ? govValueKey(profile, attr) : undefined;
        // A self-asserted request falls back to the reading the holder already
        // certified: the value, never the credential. See selfAssertedValue.
        const value = gov
            ? getProfileValue(profile, govKey ?? attr)
            : selfAssertedValue(profile, attr);
        if (gov && (govKey || isDerived(attr))) {
            if (disclosesAsToken(attr)) {
                // Gov claims are presented as enclave-signed, audience-bound
                // disclosure tokens (commit-and-prove), never the raw value.
                try {
                    attrs[attr] = await discloseAttribute(disclosureRpId(payload.rpId, voucherForAttribute(attr, payload.disclosureVouchers)), attr, payload.nonce ?? payload.sessionId, payload.disclosureVouchers, subject);
                } catch (e: any) {
                    // Never fall back to the raw gov value; omit on failure.
                    console.warn(`[CONNECT] disclosure for ${attr} failed: ${e?.message}`);
                }
            } else if (value) {
                // The enclave commits to the DG2 portrait but the marketplace
                // does not price its disclosure, so there is no voucher to
                // authorise a fresh certification. The only honest answer is the
                // wallet's stored copy: gov provenance, no fresh signature.
                // Sending it raw is not a fallback here: it is the disclosure.
                attrs[attr] = value;
            }
        } else if (!gov && value) {
            // A gov requirement is never satisfied by a self-asserted value:
            // omitting it lets the relying party see the absence, where sending
            // it would answer a question it did not ask.
            attrs[attr] = value;
        } else if (ATTRIBUTE_MAP[attr]?.deviceSourced) {
            // Device-sourceable (locale, say): read from the OS so the holder
            // is never asked for it.
            const deviceValue = getDeviceAttribute(attr);
            if (deviceValue) attrs[attr] = deviceValue;
        }
    }

    return Object.keys(attrs).length > 0 ? attrs : undefined;
}

/**
 * How long the attribute patch may take before it is given up. Generous: it
 * holds no screen, and in the device flow it is the only way the holder's
 * details reach the tokens.
 */
export const SESSION_PATCH_TIMEOUT_MS = 60_000;

/** How long the relay waits for the attribute patch before it goes ahead. */
export const SESSION_PATCH_GRACE_MS = 8_000;

/**
 * Patch resolved attributes onto the IdP auth code (POST /session/complete).
 * The SDK's frame-host does this in the iframe flow; in the device flow the
 * wallet is the only party that can. IdP-brokered payloads only (clientId
 * set, origin = the IdP); best-effort, since the sign-in itself already
 * succeeded.
 */
export async function patchSessionAttributes(
    payload: QRPayload,
    attributes: Record<string, string> | undefined,
    /** The subject the app knows the holder by, for the email's disclosure. */
    sub?: string,
): Promise<void> {
    if (!payload.clientId || !attributes || Object.keys(attributes).length === 0) return;
    if (!payload.origin || !isIdpHost(payload.origin)) return;
    const body = await withEmailProof(payload, attributes, sub);
    // Bounded: on a slow link an unanswered request must not be left open for
    // minutes (fetch has no timeout of its own).
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), SESSION_PATCH_TIMEOUT_MS);
    try {
        await fetch(`${IDP_URL}/session/complete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ session_id: payload.sessionId, attributes: body }),
            signal: abort.signal,
        });
    } catch (e: any) {
        console.warn('[CONNECT] session attribute patch failed:', e?.message);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * The patch body: the attributes, and, when an email is among them, the
 * Attribute Verifier's proof for it as `email_proof`.
 *
 * The proof that the address was checked rides on the patch and nowhere else:
 * privasys.id reads it to decide `email_verified`, and without it that claim
 * is false, which is the truth about an address the holder simply typed. It
 * goes on this direct call to privasys.id rather than through the relay,
 * which the browser can read.
 *
 * The proof is disclosed afresh to this app only, inside the sign-in's
 * biometric grace, so there is no extra prompt; best effort. `sub` is the
 * app's pairwise subject, the one the disclosure names; never the holder's
 * account-wide id, which every app would share.
 */
export async function withEmailProof(
    payload: QRPayload,
    attributes: Record<string, string>,
    sub?: string,
): Promise<Record<string, string>> {
    if (!attributes.email || !payload.clientId) return attributes;
    if (!sub) {
        console.warn('[connect] no app subject: the email is sent without its proof, so unverified');
        return attributes;
    }
    const proof = await disclosureFor('email', attributes.email, payload.clientId, sub, payload.sessionId);
    return proof ? { ...attributes, email_proof: proof } : attributes;
}

/**
 * Send the attribute patch ahead of the relay, without letting it hold the
 * sign-in for long.
 *
 * The patch goes first because in the device flow it is the only way the
 * holder's details reach the tokens, and a request started after the relay can
 * be suspended once the holder leaves the app. It is given a short while to
 * land; after that the relay goes ahead and the patch carries on by itself, up
 * to its own bound. The ceremony is already complete at privasys.id by now, so
 * the patch is accepted before the relay as well as after it. Never throws.
 */
export async function patchSessionAttributesFirst(
    payload: QRPayload,
    attributes: Record<string, string> | undefined,
    sub?: string,
): Promise<void> {
    const patch = patchSessionAttributes(payload, attributes, sub).catch((e: any) =>
        console.warn('[CONNECT] session attribute patch failed:', e?.message ?? e),
    );
    let timer: ReturnType<typeof setTimeout> | undefined;
    const grace = new Promise<void>((resolve) => {
        timer = setTimeout(resolve, SESSION_PATCH_GRACE_MS);
    });
    await Promise.race([patch, grace]);
    if (timer) clearTimeout(timer);
}
