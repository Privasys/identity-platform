// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Which attributes a sign-in asks for, which of them the holder can supply,
 * which block the sign-in, and what the consent checklist shows. Decisions
 * only: resolving and delivering the values is services/sign-in-disclosure.ts.
 */

import {
    selfAssertedValue,
    ATTRIBUTE_MAP,
    attributeLabel,
    CANONICAL_KEYS,
    disclosesAsToken,
    getProfileValue,
    govValueKey,
    isDerived,
    revealsUnderlyingValue,
} from '@/services/attributes';
import { getDeviceAttribute } from '@/services/device-attributes';
import { useConsentStore } from '@/stores/consent';
import type { UserProfile } from '@/stores/profile';
import { base64urlToBytes } from '@/utils/encoding';
import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';
import type { AttributeRequirements, QRPayload } from '@/services/sign-in-payload';

/** Ceremonial presence attribute: proven by a fresh in-flow selfie matched to
 *  the document portrait inside the enclave, never a stored profile value. */
export const PRESENCE_KEY = 'holder_present';

/**
 * The identity attributes the wallet treats as required for sign-in when the
 * IdP sends no per-attribute `essential` flag. Anything else a relying party
 * requests is optional: it is seeded if a provider supplies it, but a missing
 * optional attribute never blocks the ceremony, so a provider that cannot
 * supply one attribute (Google has no `nickname` claim) cannot deadlock it.
 */
const REQUIRED_ATTRIBUTE_KEYS = new Set(['email', 'name']);

/**
 * Whether a requested attribute blocks sign-in. The IdP's per-attribute
 * `essential` flag (threaded via `attributeRequirements`) decides; without it,
 * the email+name rule above does.
 */
export function isEssential(attr: string, reqs?: AttributeRequirements): boolean {
    const r = reqs?.[attr];
    if (r) return r.essential;
    return REQUIRED_ATTRIBUTE_KEYS.has(attr);
}

/**
 * Assurance level an attribute must carry. 'gov' means it can only come from an
 * enclave-backed identity verification and must never be hand-typed; 'any'
 * (the default) accepts a provider or manual value.
 */
export function assuranceFor(attr: string, reqs?: AttributeRequirements): string {
    return reqs?.[attr]?.assurance ?? 'any';
}

/** Subset of missing attributes that block sign-in (the rest are optional). */
export function getRequiredMissing(missing: string[], reqs?: AttributeRequirements): string[] {
    return missing.filter((k) => isEssential(k, reqs));
}

/**
 * The requested attributes the holder's profile cannot answer yet. `sub` is
 * excluded since it is always derivable, and only canonical attributes count:
 * unknown keys are ignored.
 */
export function getMissingAttributes(
    payload: QRPayload,
    profile: UserProfile | null,
): string[] {
    const requested = payload.requestedAttributes;
    if (!requested?.length) return [];

    const missing: string[] = [];
    for (const attr of requested) {
        if (attr === 'sub') continue;
        if (!CANONICAL_KEYS.has(attr)) continue;
        const needsGov = assuranceFor(attr, payload.attributeRequirements) === 'gov';
        // A derived insight (document_valid, age_band) has no stored value by
        // construction: the enclave computes it from the identity receipt at
        // disclosure time. Asking the holder to supply one would be asking them
        // to type an answer only their passport can give.
        if (isDerived(attr)) continue;
        // A 'gov' requirement is only satisfied by a document-verified value,
        // never a provider or manually typed one. govValueKey enforces that and
        // returns undefined when the holder has nothing that qualifies.
        if (needsGov) {
            if (profile && govValueKey(profile, attr)) continue;
            missing.push(attr);
            continue;
        }
        // selfAssertedValue, not getProfileValue: a free key whose certified
        // twin holds the reading is NOT missing. This is the site that decides
        // whether the acquisition screen appears at all, and it must not ask
        // for a date of birth the wallet has already certified.
        if (profile && selfAssertedValue(profile, attr)) {
            continue;
        } else if (ATTRIBUTE_MAP[attr]?.deviceSourced && getDeviceAttribute(attr)) {
            // Device-sourceable attributes are never "missing" if the OS can
            // supply them (locale from expo-localization).
            continue;
        }
        missing.push(attr);
    }
    return missing;
}

/**
 * The essential attributes a resolved disclosure set does not carry. A sign-in
 * that lacks one is not relayed: the app would receive a session that looks
 * complete and is not (a paid proof whose voucher lapsed, a disclosure the
 * enclave refused). Presence is the one exception: its failure is itself the
 * answer, reported to the app (see resolveRequestedAttributes).
 */
export function undeliveredEssentials(
    payload: QRPayload,
    attributes: Record<string, string> | undefined,
): string[] {
    return (payload.requestedAttributes ?? []).filter(
        (k) =>
            k !== 'sub' &&
            k !== PRESENCE_KEY &&
            isEssential(k, payload.attributeRequirements) &&
            !attributes?.[k],
    );
}

/** One row on the sign-in consent screen. */
export interface SignInConsentItem {
    key: string;
    label: string;
    /** The relying party requires it to complete sign-in (locked on). */
    essential: boolean;
    /** Gov-assurance: shared as an enclave-signed, paid disclosure token. */
    gov: boolean;
    /** Whether the wallet can supply it right now (profile or device value). */
    hasValue: boolean;
    /**
     * The value that will actually be sent, when the wallet can resolve one
     * AND the attribute discloses raw. Token-disclosed attributes deliberately
     * have none: the relying party may only learn a predicate ("over 18"), so
     * printing the date of birth beside "these exact values will be sent"
     * would overstate what leaves the wallet.
     */
    preview?: string;
}

/** Stable per-relying-party consent key. `rpId` is the shared FIDO2 RP
 *  (privasys.id) for every IdP-brokered client, so consent keys on the
 *  client identity; an IdP that sends no clientId falls back to appName@rpId. */
export function consentKeyFor(payload: QRPayload): string {
    return payload.clientId || `${payload.appName ?? ''}@${payload.rpId}`;
}

/**
 * What the consent screen must cover: every requested canonical attribute the
 * wallet could share, either a present profile/device value or an essential
 * one the acquisition step will collect. Optional attributes with no value
 * cannot be shared and are not asked about. `sub` is the sign-in itself, never
 * listed.
 */
export function buildConsentPlan(
    payload: QRPayload,
    profile: UserProfile | null,
): SignInConsentItem[] {
    const reqs = payload.attributeRequirements;
    return (payload.requestedAttributes ?? [])
        .filter((k) => k !== 'sub' && (ATTRIBUTE_MAP[k] || k === PRESENCE_KEY))
        .map((key) =>
            key === PRESENCE_KEY
                ? {
                    // Ceremonial: collected by the in-flow selfie check, so it
                    // is always "available". The holder decides on this screen
                    // whether the ceremony runs at all.
                    key,
                    label: attributeLabel(key),
                    essential: isEssential(key, reqs),
                    gov: true,
                    hasValue: true,
                }
                : {
                    key,
                    label: attributeLabel(key),
                    essential: isEssential(key, reqs),
                    gov: assuranceFor(key, reqs) === 'gov',
                    // Same resolution the disclosure step uses, or the consent
                    // screen would offer a gov first name the wallet then cannot
                    // find (it is stored as `given_name_id`) and hide a derived
                    // insight it can in fact produce.
                    hasValue:
                        isDerived(key) ||
                        !!(profile && (assuranceFor(key, reqs) === 'gov'
                            ? govValueKey(profile, key)
                            : selfAssertedValue(profile, key))) ||
                        !!ATTRIBUTE_MAP[key]?.deviceSourced,
                    preview: previewValue(profile, key, assuranceFor(key, reqs) === 'gov'),
                })
        .filter((i) => i.hasValue || i.essential);
}

/**
 * The value the relying party will actually receive for `key`, or undefined
 * when there is nothing honest to show.
 *
 * Undefined for: GOV attributes answered by an enclave-signed token that
 * carries only a predicate such as "over 18" (printing the date of birth
 * would overstate what leaves the wallet), derived insights
 * (computed in the enclave, never stored), device-sourced values (resolved
 * asynchronously at disclosure time), and the ceremonial presence key
 * (produced by the live check, not held).
 *
 * The gov qualifier on that first case is load-bearing. `disclosesAsToken` is
 * written for government keys, where the question is voucher-versus-raw, and
 * it answers `true` for anything with no explicit `disclosure` field, which
 * is every ordinary self-asserted attribute. Testing it unconditionally would
 * suppress the value of every plain attribute the holder has. A self-asserted
 * email IS sent raw, and showing it is the entire point of the line that says
 * these exact values will be sent.
 *
 * A certified field (birthdate_id, given_name_id...) is also answered by a
 * token, but the token's readable value IS the certified value
 * (revealsUnderlyingValue): the row shows it, and never says "proof only".
 */
export function previewValue(
    profile: UserProfile | null,
    key: string,
    gov: boolean,
): string | undefined {
    if (!profile) return undefined;
    if (key === PRESENCE_KEY || isDerived(key) || ATTRIBUTE_MAP[key]?.deviceSourced) return undefined;
    if (gov) {
        if (disclosesAsToken(key) && !revealsUnderlyingValue(key)) return undefined;
        const govKey = govValueKey(profile, key);
        return (govKey ? getProfileValue(profile, govKey) : undefined) || undefined;
    }
    return selfAssertedValue(profile, key) || undefined;
}

/**
 * The tick state a freshly-shown checklist starts from: essentials locked on,
 * a previously decided attribute restored to what the holder chose last time,
 * and an undecided one on unless it is gov-assurance (those are explicit
 * opt-in). Shared by the approval screen and the standalone consent screen so
 * the two can never drift into offering different defaults.
 */
export function defaultConsentSelection(
    plan: SignInConsentItem[],
    payload: QRPayload,
    att: AttestationResult | null,
): Set<string> {
    const key = consentKeyFor(payload);
    const meas = att?.mrtd ?? att?.mrenclave ?? '';
    const codeHash = att?.workload_code_hash ?? '';
    const consent = useConsentStore.getState();
    const standing = consent.getStandingConsent(key, meas, codeHash);
    const decided = new Set(consent.getRecordsForApp(key)[0]?.requestedAttributes ?? []);
    const prevApproved = new Set(standing?.attributes ?? []);
    return new Set(
        plan
            .filter((i) => i.essential || (decided.has(i.key) ? prevApproved.has(i.key) : !i.gov))
            .map((i) => i.key),
    );
}

/** Outcome of a fresh-presence ceremony, for honest wallet UX.
 *  - null: presence was not part of this sign-in (or the holder skipped it).
 *  - 'affirmed': the enclave confirmed the document holder is present.
 *  - 'failed-retryable': the live check did not pass, but a fresh attempt could
 *    succeed (a poor selfie capture, say); the RP was charged.
 *  - 'failed-final': the check did not pass and retrying will not help, OR the
 *    ceremony could not run (transport/enclave error). */
export type PresenceOutcome = null | 'affirmed' | 'failed-retryable' | 'failed-final';

/** Decode an SD-JWT VC disclosure (`<jws>~`) payload, value and failure block,
 *  WITHOUT verifying the signature. The relying party re-verifies the VC; the
 *  wallet only needs the shape to show the holder a truthful result. */
export function decodeDisclosurePayload(
    token: string,
): { value: unknown; failure?: { retryable?: boolean } } | null {
    const parts = token.replace(/~$/, '').split('.');
    if (parts.length < 2) return null;
    try {
        const json = new TextDecoder().decode(base64urlToBytes(parts[1]));
        const p = JSON.parse(json);
        return { value: p.value, failure: p.failure };
    } catch {
        return null;
    }
}

/** Classify the presence result from the resolved attributes, so the flow can
 *  show success, or a truthful "couldn't confirm it's you", instead of an
 *  unconditional green screen. The verifier answers a failed check with a
 *  signed failure receipt rather than an error, so a failed check arrives as a
 *  delivered token. */
export function presenceOutcome(
    payload: QRPayload,
    attributes: Record<string, string> | undefined,
    selfieProvided: boolean,
): PresenceOutcome {
    if (!(payload.requestedAttributes ?? []).includes(PRESENCE_KEY)) return null;
    const token = attributes?.[PRESENCE_KEY];
    if (!token) {
        // No presence token delivered: either the holder skipped the selfie
        // (conscious, not a failure) or the ceremony could not run at all.
        return selfieProvided ? 'failed-final' : null;
    }
    const d = decodeDisclosurePayload(token);
    if (!d) return null;
    if (d.value === true && !d.failure) return 'affirmed';
    return d.failure?.retryable ? 'failed-retryable' : 'failed-final';
}
