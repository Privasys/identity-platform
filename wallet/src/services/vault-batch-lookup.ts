// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What the control plane says of the apps and hosts a vault approval names.
 *
 * Each lookup is asked by the id inside the signed handle, and an answer about
 * any other id is refused. The answers only label what is shown: the approval
 * binds the handle and its digest, never a name looked up here.
 */

import { resolveApp } from './app-resolve';
import { fetchReleaseProvenance, publicApiGet, type ReleaseProvenance } from './release-provenance';
import { dashedAppId } from './vault-approval-batch';

/**
 * An app's name, looked up by the id in its signed handle. Null when the control
 * plane does not know the app, or answers for a different one.
 */
export async function lookupVaultBatchAppName(appIdHex: string): Promise<string | null> {
    const id = dashedAppId(appIdHex);
    const nameOf = (a: { app_id?: string; name?: string; display_name?: string } | null) =>
        a && a.app_id?.toLowerCase() === id ? a.display_name || a.name || null : null;
    // The control plane's name lookup: it answers for an app not deployed yet,
    // which an approval of its first version always is.
    const named = await publicApiGet<{ app_id?: string; name?: string; display_name?: string }>(`/api/v1/apps/${id}/name`).catch(() => null);
    if (nameOf(named)) return nameOf(named);
    // A control plane without it: resolve, which answers once the app is deployed.
    return nameOf(await resolveApp(id).catch(() => null));
}

/** A host as the control plane names it to anyone holding its id. */
export interface VaultBatchHost {
    /** Absent for a host a customer owns: its name is theirs, not published. */
    name?: string;
    region?: string;
    country?: string;
    /** The runtime release the host runs now (not the one being approved). */
    release?: string;
}

/**
 * Name the host whose /data key a batch moves, by the enclave id inside the
 * signed handle. Null when the control plane does not know that id.
 */
export async function lookupVaultBatchHost(enclaveIdHex: string): Promise<VaultBatchHost | null> {
    if (!/^[0-9a-f]{32}$/.test(enclaveIdHex)) return null;
    const enclaveId = dashedAppId(enclaveIdHex);
    const got = await publicApiGet<{
        id?: string;
        name?: string;
        region?: string;
        country?: string;
        os_release_tag?: string;
    }>(`/api/v1/enclaves/${enclaveId}/public`);
    if (!got || got.id?.toLowerCase() !== enclaveId) return null;
    const text = (v: unknown) => (typeof v === 'string' && v.length > 0 && v.length <= 80 ? v : undefined);
    return { name: text(got.name), region: text(got.region), country: text(got.country), release: text(got.os_release_tag) };
}

/**
 * The published release of the version an app's promotes name. Asked of the
 * control plane with the app id from the signed handle, so a version of any
 * other app is refused there. Null when it cannot say.
 */
export async function lookupVaultBatchVersion(appIdHex: string, versionId: string): Promise<ReleaseProvenance | null> {
    return fetchReleaseProvenance(dashedAppId(appIdHex), versionId).catch(() => null);
}
