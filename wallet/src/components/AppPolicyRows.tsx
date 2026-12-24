// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An app policy's lines on its approval card: the vault builds the bound
 * document pins, each named by the wallet's own release lookup, and, from the
 * relayed policy in force, what it removes and adds (services/app-policy-view).
 *
 * The vault builds line is from the bound document and is always shown. The
 * change lines only ever add: a relay can hide a removal by sending a doctored
 * policy in force, so the holder's reliable view is the bound line, never the
 * absence of a "removed" line. Removals are orange; additions are plain.
 *
 * A build that is a release's dev build is orange too, and says it is not for
 * production: a dev build pinned in a production policy is a mistake the
 * holder should see. Approval is not gated on it. The card cannot tell a
 * production policy from a test one (an app policy names no vaults), so it is
 * orange on every card. If the bound approval ever carries the platform, drop
 * the warning on test-platform cards so it does not become noise.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { StyleSheet, View as RNView } from 'react-native';

import { Text, usePalette } from '@/components/Themed';
import { appPolicyView } from '@/services/app-policy-view';
import { devVaultReleaseFor, vaultReleaseFor, type VaultRelease } from '@/services/vault-reshare';

const short = (d: string) => (d.length > 20 ? `${d.slice(0, 8)}…${d.slice(-8)}` : d);

/** A build as named by the release lookup: a release, none, or a lookup that could not be made. */
type Named = { kind: 'release'; release: VaultRelease } | { kind: 'unknown' } | { kind: 'unchecked' };

async function nameBuild(build: string): Promise<Named> {
    try {
        const prod = await vaultReleaseFor(build);
        if (prod) return { kind: 'release', release: prod };
        const dev = await devVaultReleaseFor(build);
        return dev ? { kind: 'release', release: dev } : { kind: 'unknown' };
    } catch {
        return { kind: 'unchecked' };
    }
}

function useBuildNames(builds: readonly string[]): Record<string, Named | undefined> {
    const [names, setNames] = useState<Record<string, Named | undefined>>({});
    const key = builds.join(',');
    useEffect(() => {
        let live = true;
        void Promise.all(builds.map(async (b) => [b, await nameBuild(b)] as const)).then((all) => {
            if (live) setNames(Object.fromEntries(all));
        });
        return () => {
            live = false;
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [key]);
    return names;
}

export function AppPolicyRows({ document, currentDocument }: { document: string; currentDocument?: unknown }) {
    const { t } = useTranslation();
    const p = usePalette();
    const view = appPolicyView(document, currentDocument);
    const shown = [...(view.builds ?? []), ...(view.changes.builds?.removed ?? [])];
    const names = useBuildNames(shown);

    const buildName = (b: string): { text: string; warn: boolean } => {
        const n = names[b];
        if (!n) return { text: short(b), warn: false };
        if (n.kind === 'release') {
            const name = t(n.release.dev ? 'vaultApprovals.policyVaultBuildDev' : 'vaultApprovals.vaultReleaseName', {
                version: n.release.version,
            });
            return { text: `${name} · ${short(b)}`, warn: n.release.dev === true };
        }
        return {
            text: `${t(n.kind === 'unknown' ? 'vaultApprovals.networkUnrecognised' : 'vaultApprovals.policyVaultBuildUnchecked')} · ${short(b)}`,
            warn: true,
        };
    };

    const line = (text: string, warn: boolean, testID: string, key?: string) => (
        <RNView style={local.line} testID={testID} key={key}>
            {warn ? <Ionicons name="warning-outline" size={15} color={p.warnText} /> : null}
            <Text style={[local.text, { color: warn ? p.warnText : p.textSecondary }]}>{text}</Text>
        </RNView>
    );

    const c = view.changes;
    return (
        <RNView style={local.box} testID="app-policy-rows">
            <Text style={[local.label, { color: p.textSecondary }]}>{t('vaultApprovals.policyVaultBuilds')}</Text>
            {view.builds
                ? view.builds.map((b) => {
                      const n = buildName(b);
                      return line(n.text, n.warn, 'app-policy-build', b);
                  })
                : line(t('vaultApprovals.policyVaultBuildsKept'), false, 'app-policy-builds-kept')}
            {c.builds?.removed.map((b) =>
                line(t('vaultApprovals.policyVaultBuildRemoved', { build: buildName(b).text }), true, 'app-policy-build-removed', `r${b}`),
            )}
            {c.builds?.added.map((b) =>
                line(t('vaultApprovals.policyVaultBuildAdded', { build: buildName(b).text }), false, 'app-policy-build-added', `a${b}`),
            )}
            {c.owners?.removed.map((o) => line(t('vaultApprovals.policyOwnerRemoved', { owner: short(o) }), true, 'app-policy-owner-removed', `ro${o}`))}
            {c.owners?.added.map((o) => line(t('vaultApprovals.policyOwnerAdded', { owner: short(o) }), false, 'app-policy-owner-added', `ao${o}`))}
            {c.domains?.removed.map((d) => line(t('vaultApprovals.policyDomainRemoved', { domain: d }), true, 'app-policy-domain-removed', `rd${d}`))}
            {c.domains?.added.map((d) => line(t('vaultApprovals.policyDomainAdded', { domain: d }), false, 'app-policy-domain-added', `ad${d}`))}
            {c.callers ? line(t('vaultApprovals.policyCallersChange'), true, 'app-policy-callers-change') : null}
        </RNView>
    );
}

const local = StyleSheet.create({
    box: { gap: 4, marginTop: 6 },
    label: { fontSize: 13, fontWeight: '600' },
    line: { flexDirection: 'row', alignItems: 'flex-start', gap: 6 },
    text: { flex: 1, fontSize: 13, lineHeight: 18 },
});
