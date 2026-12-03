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

/** Whether `host` is the one `rpId` names or under it, as WebAuthn has it. */
export function isRpHost(host: string, rpId: string): boolean {
    const h = bare(host);
    const rp = bare(rpId);
    return rp !== '' && (h === rp || h.endsWith(`.${rp}`));
}
