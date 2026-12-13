// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The canonical attribute referential: what a relying party can ask for, at
 * which assurance, and which disclosures the marketplace prices.
 *
 * The bundled copy is generated from shared/canonical-attributes.json by
 * `npm run sync-shared`, and CI fails when it differs. The identity provider
 * serves the same document for consumers that are not on this SDK.
 */

import canonicalDoc from './shared/canonical-attributes.json';

/** Registry assurance vocabulary (the `assurance` column of the marketplace's
 *  `attributes` table), not the none/provider/gov ladder used inside tokens. */
const SELF_ASSERTED = 'self_asserted';
const GOV_VERIFIED = 'gov_verified';

/**
 * The registry-facing half of an attribute. `key` is the `<namespace>:<name>`
 * spelling a voucher and a billing grant must agree on; a bare name is refused
 * at reservation time. It is not `privasys:` + the canonical key either: the
 * registry names the field the enclave meters, so `given_name_id` is sold as
 * `privasys:given_name`. Price is deliberately absent, since the control plane
 * owns it and may reprice at any time.
 */
export interface AttributeMarketplace {
    key: string;
    billable: boolean;
}

/** What sharing an attribute tells an app about who the holder is (`identifiesOf`). */
export type Identifies = 'alone' | 'combined';

/** One canonical attribute. */
export interface CanonicalAttribute {
    /** Canonical key, following OIDC Standard Claims where one applies. */
    key: string;
    /** Human-readable label, for a picker or a consent screen. */
    label: string;
    /** The OIDC scope that reaches this key, for a client still requesting by
     *  scope. A request-only key is reachable only by name. */
    scope: string;
    /** Whether a trusted party can verify the value (an OIDC claim such as
     *  email_verified), short of a government document. */
    verifiable?: boolean;
    /** Whether the identity-verifier enclave can evidence this attribute,
     *  either because the key IS the government-backed one or because it has
     *  one (see `govKey`). */
    identityVerifiable?: boolean;
    /** Whether the holder may hold more than one value (several emails). */
    multiValued?: boolean;
    /** The value set that constrains this attribute, relative to the issuer. */
    valuesUrl?: string;
    /** This key's own assurance. Read it through `assuranceOf`, which supplies
     *  the fallback an older copy of the document relies on. */
    assurance?: string;
    /** The government-backed twin of a self-asserted key. */
    govKey?: string;
    /** The spelling that replaces a genuinely retired key. Unset on every key
     *  today: the two that predated the `_id` convention became pairs instead. */
    supersededBy?: string;
    /** Never reached by a scope: the relying party must name it. */
    requestOnly?: boolean;
    /** The identity-verifier field the disclosure opens, when it differs. */
    certifiedField?: string;
    /** 'raw' for a government-sourced value the enclave will not re-certify. */
    disclosure?: string;
    /** No stored value: computed in the enclave from the identity receipt. */
    derived?: boolean;
    /** Present only when the marketplace sells this attribute. */
    marketplace?: AttributeMarketplace;
    /** What sharing this key tells an app about who the holder is. Read it
     *  through `identifiesOf`, which applies the referential's rules for a
     *  missing field and a value this SDK does not know. */
    identifies?: string;
}

/** The canonical list, in referential order. */
export const CANONICAL_ATTRIBUTES: CanonicalAttribute[] =
    (canonicalDoc as { attributes: CanonicalAttribute[] }).attributes;

/** Lookup by canonical key. */
export const ATTRIBUTE_MAP: Record<string, CanonicalAttribute> = Object.fromEntries(
    CANONICAL_ATTRIBUTES.map((a) => [a.key, a]),
);

/**
 * This key's assurance in the registry's vocabulary.
 *
 * The scope fallback matters for `fetchAttributeReferential`, which may load a
 * document older than this bundle: reading an identity attribute as
 * self-asserted would badge a passport disclosure as something the holder typed.
 */
export function assuranceOf(attr: CanonicalAttribute | string | undefined): string {
    const a = typeof attr === 'string' ? ATTRIBUTE_MAP[attr] : attr;
    if (!a) return SELF_ASSERTED;
    if (a.assurance) return a.assurance;
    return a.scope === 'identity' ? GOV_VERIFIED : SELF_ASSERTED;
}

/** Whether disclosing this key means disclosing something a government document
 *  evidenced. This is the distinction to show a user, not the `_id` suffix. */
export function isGovVerified(attr: CanonicalAttribute | string | undefined): boolean {
    return assuranceOf(attr) === GOV_VERIFIED;
}

/**
 * What sharing a key tells an app about who the holder is: `alone` when the
 * value on its own names or reaches the person (an email, a name, a document
 * number), so two apps that both receive it can link their records of the
 * holder; `combined` when it identifies the holder together with other details
 * (a date or place of birth); undefined when it does not identify (an age
 * check, a nationality).
 *
 * The referential's rules (`$identifiesComment`): a value this SDK does not
 * know counts as `alone`, and so does a key this SDK does not know, so a newer
 * referential never shows less of a warning. For a document loaded by
 * `fetchAttributeReferential`, the stricter of its value and this bundle's
 * wins (alone, then combined, then none), so a fetched document never softens
 * the bundle; a key of such a document that this bundle does not know, without
 * the field, counts as `alone`.
 */
export function identifiesOf(attr: CanonicalAttribute | string | undefined): Identifies | undefined {
    const a = typeof attr === 'string' ? bundledAttribute(attr) : attr;
    if (!a) return 'alone';
    const bundled = bundledAttribute(a.key);
    // A fetched key this bundle does not know, without the field: whether its
    // document predates the field cannot be told, so it warns.
    if (!bundled && a.identifies === undefined) return 'alone';
    // The stricter of the given and the bundled value: a fetched document
    // never softens what this bundle says.
    const rank = Math.max(identifiesRank(a.identifies), bundled ? identifiesRank(bundled.identifies) : 0);
    return rank === 2 ? 'alone' : rank === 1 ? 'combined' : undefined;
}

/** none 0, combined 1, alone 2; a value this SDK does not know is alone. */
function identifiesRank(value: string | undefined): number {
    if (value === undefined) return 0;
    return value === 'combined' ? 1 : 2;
}

/** The bundled attribute of a key, own properties only ('toString' is no key). */
function bundledAttribute(key: string): CanonicalAttribute | undefined {
    return Object.prototype.hasOwnProperty.call(ATTRIBUTE_MAP, key) ? ATTRIBUTE_MAP[key] : undefined;
}

/** Whether requesting this attribute costs the relying party credits. The PRICE
 *  is not here: the control plane owns it and may reprice, so ask the catalogue
 *  when the number matters. */
export function isBillable(attr: CanonicalAttribute | string | undefined): boolean {
    const a = typeof attr === 'string' ? ATTRIBUTE_MAP[attr] : attr;
    return a?.marketplace?.billable === true;
}

/** The `<namespace>:<name>` spelling the marketplace prices this attribute
 *  under, or undefined when it sells no such disclosure. Never rebuild it as
 *  `privasys:${key}`: the namespace belongs to whichever provider sells the
 *  attribute, and an `_id` key is sold under the field the enclave meters. */
export function marketplaceKeyOf(attr: CanonicalAttribute | string | undefined): string | undefined {
    const a = typeof attr === 'string' ? ATTRIBUTE_MAP[attr] : attr;
    return a?.marketplace?.key;
}

/**
 * The attributes worth offering an integrator, newest spelling only.
 *
 * A key marked `supersededBy` still resolves and must never be removed, but
 * putting both spellings in a picker asks a developer to choose between two
 * names for one disclosure. They are hidden here and remain reachable by key.
 */
export function requestableAttributes(
    all: CanonicalAttribute[] = CANONICAL_ATTRIBUTES,
): CanonicalAttribute[] {
    return all.filter((a) => !a.supersededBy);
}

/**
 * Fetch the referential the IdP is serving right now.
 *
 * The bundled list is the one this SDK version was built against; the live
 * document is the one the IdP will actually honour, and between a new attribute
 * shipping and an integrator upgrading their dependency the two differ. Use this
 * when a picker should offer what the platform sells today rather than what this
 * bundle knew about. Everything else in this module works on either list, which
 * is why the accessors take an attribute as well as a key.
 */
export async function fetchAttributeReferential(
    issuerUrl = 'https://privasys.id',
): Promise<CanonicalAttribute[]> {
    const res = await fetch(`${issuerUrl.replace(/\/$/, '')}/referential/canonical-attributes.json`);
    if (!res.ok) throw new Error(`referential ${res.status}`);
    const doc = (await res.json()) as { attributes?: CanonicalAttribute[] };
    return doc.attributes ?? [];
}
