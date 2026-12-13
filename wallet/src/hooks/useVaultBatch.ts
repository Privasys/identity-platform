// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A batch of vault operations, fetched and verified, with what the wallet looks
 * up about it before Approve is offered: the vaults' published release and
 * platform, and the control plane's names for the apps and hosts it names.
 *
 * The list itself is verified against what the passkey will sign
 * (services/vault-approval-batch); a batch that is gone is forgotten. The
 * lookups only label what is shown and are never waited for, except that the
 * card holds Approve until every app has an answer.
 */

import { useCallback, useEffect, useState } from 'react';

import { fetchVaultBatch } from '@/services/vault-approval-api';
import { describeVaultHandle, groupVaultBatch, type VerifiedVaultBatch } from '@/services/vault-approval-batch';
import { releaseVerdict, type ReleaseVerdict } from '@/services/vault-approval-v2';
import {
    lookupVaultBatchAppName,
    lookupVaultBatchHost,
    lookupVaultBatchVersion,
    type VaultBatchHost,
} from '@/services/vault-batch-lookup';
import { useVaultApprovalsStore } from '@/stores/vaultApprovals';

export type VaultBatchPhase =
    | { kind: 'loading' }
    | { kind: 'failed' }
    | { kind: 'gone' }
    | { kind: 'refused' }
    | { kind: 'ready'; batch: VerifiedVaultBatch };

export interface VaultBatchState {
    phase: VaultBatchPhase;
    /** Fetch the batch again (the retry after a failure). */
    load: () => Promise<void>;
    /** The vaults' release, for a batch that names its vaults; null when it names none. */
    release: { kind: 'checking' } | ReleaseVerdict | null;
    /** An app's name by its id: a string once the control plane confirms it, null when it could not, absent while asking. */
    names: Record<string, string | null>;
    /** A host by its enclave id, as the control plane names it. */
    hosts: Record<string, VaultBatchHost | null>;
    /** An app's published version label by its app id. */
    versions: Record<string, string | null>;
}

export function useVaultBatch(batchId: string): VaultBatchState {
    const forgetBatch = useVaultApprovalsStore((s) => s.forgetBatch);
    const [phase, setPhase] = useState<VaultBatchPhase>({ kind: 'loading' });
    const [names, setNames] = useState<Record<string, string | null>>({});
    const [hosts, setHosts] = useState<Record<string, VaultBatchHost | null>>({});
    const [versions, setVersions] = useState<Record<string, string | null>>({});
    // A v2 batch names its vaults: their build, as a published Enclave Vault
    // release on a named platform (releaseVerdict), before Approve is offered.
    // Absent for a batch that names none.
    const [release, setRelease] = useState<{ kind: 'checking' } | ReleaseVerdict | null>(null);

    const batch = phase.kind === 'ready' ? phase.batch : null;
    useEffect(() => {
        if (!batch?.builds) {
            setRelease(null);
            return;
        }
        let cancelled = false;
        setRelease({ kind: 'checking' });
        void releaseVerdict(batch.builds, {
            billingIds: batch.billingIds ?? [],
            members: batch.members,
            identities: batch.memberIdentities,
        }).then((verdict) => {
            if (!cancelled) setRelease(verdict);
        });
        return () => {
            cancelled = true;
        };
    }, [batch]);

    const load = useCallback(async () => {
        setPhase({ kind: 'loading' });
        try {
            const found = await fetchVaultBatch(batchId);
            if (found.kind === 'ok') {
                // Verified, which includes having at least one entry.
                setPhase({ kind: 'ready', batch: found.batch });
                return;
            }
            if (found.kind === 'gone') forgetBatch(batchId);
            setPhase({ kind: found.kind });
        } catch {
            setPhase({ kind: 'failed' });
        }
    }, [batchId, forgetBatch]);

    useEffect(() => {
        void load();
    }, [load]);

    useEffect(() => {
        if (!batch) return;
        let cancelled = false;
        const ids = new Set(batch.entries.map((e) => describeVaultHandle(e.handle).appId).filter(Boolean));
        for (const id of ids as Set<string>) {
            void lookupVaultBatchAppName(id)
                .catch(() => null)
                .then((name) => {
                    if (!cancelled) setNames((prev) => ({ ...prev, [id]: name || null }));
                });
        }
        for (const group of groupVaultBatch(batch.entries)) {
            const id = group.id;
            if (!id) continue;
            if (group.subject === 'host') {
                void lookupVaultBatchHost(id)
                    .catch(() => null)
                    .then((host) => {
                        if (!cancelled) setHosts((prev) => ({ ...prev, [id]: host }));
                    });
            } else if (group.subject === 'app' && group.versionIdHint) {
                void lookupVaultBatchVersion(id, group.versionIdHint).then((prov) => {
                    const label = prov?.workload_release?.label || prov?.version?.label || null;
                    if (!cancelled) setVersions((prev) => ({ ...prev, [id]: label }));
                });
            }
        }
        return () => {
            cancelled = true;
        };
    }, [batch]);

    return { phase, load, release, names, hosts, versions };
}
