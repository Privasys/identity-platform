// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/** Whose host is it: privasys.id's, or a passkey's own? Pure, so every caller can share it. */

const bare = (host: string): string =>
    host
        .trim()
        .toLowerCase()
        .replace(/^[a-z]+:\/\//, '')
        .replace(/[/?#].*$/, '')
        .replace(/^.*@/, '')
        .replace(/:\d*$/, '')
        .replace(/\.+$/, '');

export const IDP_URL = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';
const IDP = bare(IDP_URL);

/**
 * Whether `host` is privasys.id or under it, however it is written. A host
 * that is missing counts as privasys.id.
 */
export function isIdpHost(host: string | undefined): boolean {
    const h = bare(host ?? '');
    return h === '' || h === IDP || h.endsWith(`.${IDP}`);
}

/**
 * Every Privasys enclave is published under one of these, and nothing else is.
 *
 * RA-TLS v2 makes the caller state up front whether it expects an attested peer,
 * so the wallet has to decide before it opens the connection rather than
 * inspecting a certificate and finding out. The hostname IS the rule.
 *
 * The test fleet is a separate suffix rather than a wildcard over
 * `privasys.org`, because the difference between "an enclave" and "a Privasys
 * web property" is exactly what this decides. `privasys.id` and
 * `api.developer.privasys.org` are ours too and neither is an enclave.
 *
 * A host under the test suffix does NOT also match the production one:
 * `x.apps.test.privasys.org` does not end in `.apps.privasys.org`, so both have
 * to be listed.
 */
export const ENCLAVE_HOST_SUFFIXES = ['.apps.privasys.org', '.apps.test.privasys.org'];

/**
 * Whether `host` belongs to the site `rpId` names: that host or one under it.
 * An enclave app is a site of its own, so there only the very host does.
 */
export function isSiteHost(host: string, rpId: string): boolean {
    if (!isRpHost(host, rpId)) return false;
    const h = bare(host);
    return h === bare(rpId) || !ENCLAVE_HOST_SUFFIXES.some((s) => h.endsWith(s));
}

/** Whether `host` is the one `rpId` names or under it, as WebAuthn has it. */
export function isRpHost(host: string, rpId: string): boolean {
    const h = bare(host);
    const rp = bare(rpId);
    return rp !== '' && (h === rp || h.endsWith(`.${rp}`));
}
