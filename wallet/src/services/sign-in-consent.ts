// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The holder's decisions about what a sign-in shares: the remembered one that
 * can stand in for the sign-in screen, and the one the screen records.
 *
 * Nothing here is written until the holder approves a screen: the sign-in
 * screen (answerSignInScreen) or the app approval screen (commitSignInConsent).
 * Deny, back, or leaving the screen record nothing.
 */

import { mergeStepUpConsent } from '@/services/attribute-approval-api';
import { snapshotDisclosed } from '@/services/consent';
import { consentKeyFor, type SignInConsentItem } from '@/services/sign-in-attributes';
import type { QRPayload } from '@/services/sign-in-payload';
import { useConsentStore } from '@/stores/consent';
import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';

function measurementOf(att: AttestationResult | null): { meas: string; codeHash: string } {
    return { meas: att?.mrtd ?? att?.mrenclave ?? '', codeHash: att?.workload_code_hash ?? '' };
}

/**
 * The remembered ("Always share") decision for this exact enclave, when it
 * covers every attribute the plan asks for; null when there is none.
 *
 * An EMPTY plan is never covered. It satisfies `every()` vacuously, so a
 * request the wallet could not put on the screen (a government key whose value
 * it cannot resolve) would silently reuse the previous decision and share the
 * OLD attributes without asking. An empty plan means the wallet has nothing to
 * offer, which is exactly when a remembered decision must not stand in.
 */
export function rememberedConsent(
    payload: QRPayload,
    att: AttestationResult | null,
    plan: readonly SignInConsentItem[],
): Set<string> | null {
    // A device sign-in never stands on a remembered decision, even one made
    // before this rule.
    if (plan.length === 0 || payload.device === true) return null;
    const key = consentKeyFor(payload);
    const { meas, codeHash } = measurementOf(att);
    const consent = useConsentStore.getState();
    const standing = consent.getStandingConsent(key, meas, codeHash);
    const latest = consent.getRecordsForApp(key)[0];
    if (!standing || !latest?.persistent) return null;
    const decided = new Set(latest.requestedAttributes ?? []);
    if (!plan.every((i) => decided.has(i.key))) return null;
    return new Set(standing.attributes);
}

/**
 * Record one disclosure decision, and return the set that gates this
 * sign-in's disclosures. The one place that decides what a decision means, so
 * the record, the standing grant and the gating set can never disagree.
 *
 * A step-up decision covers only the DELTA the screen showed, but the stored
 * grant is the whole set: writing the delta alone would silently revoke
 * everything approved before. It is merged with the prior decision.
 */
export function commitSignInConsent(
    payload: QRPayload,
    att: AttestationResult | null,
    items: readonly SignInConsentItem[],
    selected: ReadonlySet<string>,
    rememberAsked: boolean,
): Set<string> {
    // Nothing is remembered from a device sign-in.
    const remember = rememberAsked && payload.device !== true;
    const key = consentKeyFor(payload);
    const { meas, codeHash } = measurementOf(att);
    const teeType =
        att?.tee_type === 'sgx' || att?.tee_type === 'tdx' ||
        att?.tee_type === 'sev-snp' || att?.tee_type === 'nvidia-gpu'
            ? att.tee_type
            : ('none' as const);
    const approved = items.filter((i) => i.essential || selected.has(i.key)).map((i) => i.key);
    const denied = items.filter((i) => !i.essential && !selected.has(i.key)).map((i) => i.key);
    const now = Math.floor(Date.now() / 1000);
    const consent = useConsentStore.getState();
    const isStepUp = payload.mode === 'attribute-step-up';
    const priorLatest = isStepUp ? consent.getRecordsForApp(key)[0] : undefined;
    const priorApproved = isStepUp
        ? (consent.getStandingConsent(key, meas, codeHash)?.attributes ?? priorLatest?.approvedAttributes ?? [])
        : [];
    const approvedSet = isStepUp ? mergeStepUpConsent(priorApproved, approved) : approved;
    consent.addRecord({
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`,
        rpId: key,
        origin: payload.rpId,
        appName: payload.appName,
        requestedAttributes: isStepUp
            ? mergeStepUpConsent(priorLatest?.requestedAttributes, items.map((i) => i.key))
            : items.map((i) => i.key),
        approvedAttributes: approvedSet,
        // What is going out, captured now: the profile is the source for both,
        // and it can change before the holder ever reads this back.
        disclosed: snapshotDisclosed(approvedSet),
        deniedAttributes: denied,
        decision: denied.length === 0 ? 'approved' : approved.length === 0 ? 'denied' : 'partial',
        persistent: remember,
        teeType,
        enclaveMeasurement: meas,
        codeHash,
        consentedAt: now,
        expiresAt: 0,
    });
    if (remember) {
        consent.setStandingConsent({
            rpId: key,
            attributes: approvedSet,
            enclaveMeasurement: meas,
            codeHash,
            grantedAt: now,
        });
    }
    return new Set(approvedSet);
}

/**
 * The holder approved the sign-in screen: the set that gates the sign-in.
 *
 * With no data on the screen there is nothing to record. When a remembered
 * decision was on the screen and the holder kept it as it was, it stands and no
 * new record is written: a notification sign-in shows the screen every time,
 * and a record per sign-in would only repeat the same decision.
 */
export function answerSignInScreen(o: {
    payload: QRPayload;
    att: AttestationResult | null;
    items: readonly SignInConsentItem[];
    selected: ReadonlySet<string>;
    remember: boolean;
    remembered: ReadonlySet<string> | null;
}): Set<string> {
    if (o.items.length === 0) return new Set();
    if (o.remembered && o.remember) {
        const kept = o.items.every(
            (i) => i.essential || o.selected.has(i.key) === o.remembered!.has(i.key),
        );
        if (kept) return new Set(o.remembered);
    }
    return commitSignInConsent(o.payload, o.att, o.items, o.selected, o.remember);
}
