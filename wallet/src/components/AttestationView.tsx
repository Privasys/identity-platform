// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The approval screen: "Authentication request".
 *
 * Shown whenever the wallet is about to let an app in, and shared by every
 * flow that sends data to an enclave (sign-in, Drive, the KYC verifier) so all
 * of them present the same familiar step.
 *
 * STRUCTURE, which is the whole design:
 *
 *   header      "Authentication request", and nothing else. The situation,
 *               named, in the same green-and-white band every other screen in
 *               the wallet uses.
 *   the app     The ask as a sentence, then one card of properties (address,
 *               publisher, workload hash, source code, enclave) closed by the
 *               verdict row. The verdict sits INSIDE the card so it reads as a
 *               conclusion drawn over those facts rather than a badge stuck on
 *               top, and so that a failed verification changes one row instead
 *               of reshuffling the screen.
 *   your data   Only when attributes are requested. A checklist: required rows
 *               locked on, optional rows tickable.
 *   also uses   Declared cross-enclave dependencies.
 *   details     Everything else, EXPANDED. The action bar is fixed, so length
 *               costs nothing and a collapsed section would read as "we would
 *               rather you did not look".
 *
 * There is deliberately no app icon and no identity block. They cost about
 * eighty vertical pixels before the reader learns anything actionable, and the
 * app name is already carried in bold by the sentence. What could not be
 * dropped is the ADDRESS, which is the one field an impostor cannot fake, so
 * it is the first properties row, directly above the publisher.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useMemo, useState, type ReactNode } from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, View as RNView } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { Trans, useTranslation } from 'react-i18next';

import { ExternalLink } from '@/components/ExternalLink';
import { taskStyles } from '@/components/task-styles';
import { Text, View, usePalette, type Palette } from '@/components/Themed';
import type { AttestationDiff } from '@/services/attestation-diff';
import type { OsRelease, WorkloadRelease } from '@/services/release-provenance';
import { sourceRow, type StoreListing } from '@/services/store-listing';
import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';
import { useBandless } from '@/components/pane';
import { SubPageHeader } from '@/components/SubPageHeader';

/**
 * The outcome of the enclave verification the screen is showing, so the view
 * can render the right recovery UX:
 *  - `verified`   — trusted; normal Approve/Reject.
 *  - `unreachable`— the attestation service could not be reached (no verdict).
 *    We offer a plain "Continue anyway", since this is an availability issue.
 *    `deviceUnattested` narrows it further: the service was never asked,
 *    because this phone could not prove it runs a genuine wallet. Same
 *    recovery UX, different sentence, because that outcome says nothing about
 *    the app on the other end.
 *  - `invalid`    — a definite bad verdict (bad quote, or the service rejected
 *    it). We show the problem and bury the override in an "Advanced" section,
 *    like a browser's invalid-certificate "proceed anyway".
 *  - `error`      — could not reach/handshake the enclave; nothing to proceed to.
 */
export interface VerificationState {
    status: 'verified' | 'unreachable' | 'invalid' | 'error';
    mode: 'deterministic' | 'challenge';
    /** True when a fresh nonce + TLS channel binder were folded in this run. */
    challenged: boolean;
    message?: string;
    /** `unreachable` because THIS DEVICE could not attest, so the service was
     *  never called. See the note above. */
    deviceUnattested?: boolean;
}

/**
 * Why we trust the current attestation.
 *
 * - `fresh-as-verified`: just round-tripped to as.privasys.org with an
 *   App Attest-bound token. Highest assurance; required on first connect
 *   to a new enclave and periodically after that.
 * - `cached-trusted`: the cert measurements match a previously-verified
 *   record in the trusted-apps store and the cache is still within TTL.
 *   We did not re-contact the attestation server.
 * - `non-enclave`: the cert carried no TEE measurements (e.g. github.com
 *   behind a Let's Encrypt cert). The wallet supports FIDO2 sign-in to
 *   non-enclave RPs; attestation simply does not apply.
 */
export type AttestationVerificationLevel =
    | 'fresh-as-verified'
    | 'cached-trusted'
    | 'non-enclave';

/** One row of the requested-data checklist. */
export interface AttributeRow {
    key: string;
    label: string;
    /** The relying party requires it: locked on, never tickable. */
    essential: boolean;
    /** The value that will actually be sent, when the wallet can resolve one. */
    preview?: string;
    /** Assurance or acquisition note, shown when there is no preview. */
    note?: string;
}

/**
 * Custom OIDs the screen already renders as their own row, or that carry a
 * multi-kilobyte blob no one reads off a phone.
 *
 * Listing them twice made "All other details" longer and less useful: the
 * workload code hash is the App summary's workload hash, the config merkle
 * root is Config root, the attestation servers hash is Attestation server, and
 * the app id is what resolved the listing at the top of the screen. The quote
 * itself is the raw evidence the attestation service already checked.
 */
const SUPPRESSED_OIDS = new Set([
    '1.3.6.1.4.1.65230.2.3',   // attestation servers hash -> Attestation server
    '1.3.6.1.4.1.65230.5.1',   // workload config merkle root -> Config root
    '1.3.6.1.4.1.65230.4.2',   // workload code hash -> Workload hash
    '1.3.6.1.4.1.65230.6.1',   // workload key source -> Key source
    '1.3.6.1.4.1.65230.4.1',   // workload app id -> resolved the listing
    '1.3.6.1.4.1.65230.7.1',   // attested dependency set -> This app also uses
]);

/** "Intel SGX" / "Intel TDX" are product names and stay verbatim everywhere. */
function teeLabel(teeType?: string): string | undefined {
    if (teeType === 'sgx') return 'Intel SGX';
    if (teeType === 'tdx') return 'Intel TDX';
    if (teeType === 'sev-snp') return 'AMD SEV-SNP';
    if (teeType === 'nvidia-gpu') return 'NVIDIA GPU CC';
    return undefined;
}

export function truncateHex(hex: string): string {
    if (hex.length <= 16) return hex;
    return `${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

export function AttestationView({
    attestation,
    rpId,
    displayName,
    listing,
    header,
    isChanged,
    diff,
    verificationLevel,
    verification,
    releases,
    dependencies,
    attributes,
    spend,
    onApprove,
    onReject,
    onChallenge,
    challengeInFlight,
    reviewOnly,
}: {
    attestation: AttestationResult;
    rpId: string;
    /**
     * Human-readable app name. Undefined when nothing can name the app, which
     * is a real state: the sentence drops to "This app wants to sign you in"
     * rather than showing a DNS fragment dressed up as a name.
     */
    displayName?: string;
    /** Public store listing, when the app published one. */
    listing?: StoreListing | null;
    /** Drawn under the ask: where the request came from. */
    header?: ReactNode;
    isChanged: boolean;
    /**
     * Field-level change breakdown vs the trusted record (attestation-changed
     * step only). Drives the kind-specific banner and the "What changed" card.
     */
    diff?: AttestationDiff | null;
    verificationLevel: AttestationVerificationLevel | null;
    verification?: VerificationState;
    /**
     * Published-release links (mgmt release provenance) so the user can review
     * the actual code behind the measurements before approving.
     */
    releases?: { workload?: WorkloadRelease; os?: OsRelease } | null;
    /**
     * Attested cross-enclave dependencies this app declares (OID 7.1).
     * `published` is the transparency-log gate; `status` reflects the approval
     * cache (approved/denied/new).
     */
    dependencies?: Array<{
        name: string;
        /** `name` is the app's display name; otherwise it is the start of its id. */
        named?: boolean;
        label?: string;
        url?: string;
        status: string;
        published: boolean;
    }>;
    /**
     * The requested-attribute checklist. Supplying this makes the approval
     * screen the consent gate for the ceremony, so the caller must NOT then
     * show a separate consent screen: that would ask the same question twice
     * and the second answer would be the one that counted.
     */
    attributes?: {
        /** App name used in the section's explanatory line. */
        appLabel: string;
        items: AttributeRow[];
        selected: Set<string>;
        onToggle: (key: string) => void;
    };
    /**
     * Spend consent (acting-subject plan v2): the app asked to spend the
     * holder's platform credits on their behalf (inference, priced tools)
     * under a monthly cap. One switch and a cap; approving the screen
     * records it with the identity provider. The services the app calls are
     * deliberately not enumerated: the cap bounds all of them.
     */
    spend?: {
        appLabel: string;
        enabled: boolean;
        /** Monthly cap in credits (0 = no cap). */
        cap: number;
        /** The cap rendered for display ("£5.00 / month"). */
        capLabel: string;
        onToggle: () => void;
        /** Step the cap by one unit (+1 / -1 pound). */
        onStep: (direction: 1 | -1) => void;
    };
    onApprove: () => void;
    onReject: () => void;
    /** When provided (deterministic mode), offers a fresh challenge-mode run. */
    onChallenge?: () => void;
    challengeInFlight?: boolean;
    /** Only to review an attestation already relied on: no approve, no
     *  override, one Close (which calls onReject). */
    reviewOnly?: boolean;
}) {
    const { t } = useTranslation();
    const [advancedOpen, setAdvancedOpen] = useState(false);
    /**
     * Attribute rows whose value the user has tapped to see in full. Values are
     * truncated to one line by default because space here is scarce, but a
     * truncated value is not a value the user has actually checked, so every
     * one of them has to be openable.
     */
    const [shownInFull, setShownInFull] = useState<Set<string>>(new Set());
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const bandless = useBandless();
    const styles = useMemo(() => makeStyles(p), [p]);

    // Effective verification status. When no `verification` is supplied we keep
    // the legacy behaviour driven by the parsed cert's `valid` flag.
    const status: VerificationState['status'] =
        verification?.status ?? (attestation.valid ? 'verified' : 'invalid');
    const isVerified = status === 'verified';
    const isUnreachable = status === 'unreachable';
    const isInvalid = status === 'invalid' || status === 'error';

    // The challenge button only makes sense in deterministic mode on a result we
    // could actually verify — challenging an already-challenged or unverifiable
    // enclave has nothing to add.
    const showChallenge =
        !!onChallenge &&
        isVerified &&
        !verification?.challenged &&
        (verification?.mode ?? 'deterministic') === 'deterministic';
    // On an availability failure the same control is a plain retry: there is no
    // verdict to challenge, only a service that did not answer.
    const showRetry = !!onChallenge && isUnreachable;

    const hasAttributes = !!attributes && attributes.items.length > 0;
    const allRequired = hasAttributes && attributes!.items.every((i) => i.essential);

    // The ask. Four variants rather than a base sentence with an appended
    // clause: several languages want to restructure the whole sentence, and a
    // concatenation gives them nowhere to do it.
    // Reviewing an app (from a form or an approval) is not a sign-in, so it
    // neither says so nor asks anything.
    const askKey = reviewOnly
        ? displayName ? 'attestation.reviewIntro' : 'attestation.reviewIntroUnnamed'
        : displayName
        ? hasAttributes ? 'attestation.asksSignInAndData' : 'attestation.asksSignIn'
        : hasAttributes ? 'attestation.asksSignInAndDataUnnamed' : 'attestation.asksSignInUnnamed';

    const workloadHash = attestation.workload_code_hash;
    const source = sourceRow(listing, releases?.workload);
    const buildRunUrl = listing?.reproducibility?.build_run_url ?? releases?.workload?.build_run_url;
    const tee = teeLabel(attestation.tee_type);

    return (
        <RNView style={styles.screen}>
            {/* Same header as every other screen: the green band on a phone. */}
            {bandless ? (
                <SubPageHeader title={t(reviewOnly ? 'attestation.reviewTitle' : 'attestation.requestTitle')} back={false} />
            ) : (
                <RNView style={[styles.header, { paddingTop: insets.top + 14 }]}>
                    <Text style={styles.headerTitle}>{t(reviewOnly ? 'attestation.reviewTitle' : 'attestation.requestTitle')}</Text>
                </RNView>
            )}

            <ScrollView
                style={styles.scroll}
                contentContainerStyle={[styles.content, { paddingBottom: 24 }]}
            >
                {isChanged && (
                    <View style={styles.warningBanner}>
                        <Text style={styles.warningText}>
                            {diff
                                ? t(diff.summaryKey)
                                : t('attestation.warningGeneric')}
                        </Text>
                    </View>
                )}

                <Text style={styles.ask}>
                    <Trans
                        i18nKey={askKey}
                        values={{ app: displayName ?? '' }}
                        components={{ b: <Text style={styles.askApp} /> }}
                    />
                </Text>

                {header}

                {/* ── The app ─────────────────────────────────────────────── */}
                <Text style={styles.sectionHeader}>{t('attestation.appSummary')}</Text>
                <View style={styles.card}>
                    <View style={styles.cardBody}>
                        {/* What the app IS, before what it is called and where
                            it lives. A reader who knows nothing about this app
                            gets the one line that orients them first. */}
                        {listing?.tagline ? (
                            <PropRow
                                label={t('attestation.propDescription')}
                                value={listing.tagline}
                                wrap
                                styles={styles}
                            />
                        ) : null}
                        <PropRow
                            label={t('attestation.propAddress')}
                            value={rpId}
                            // The one value that must never be truncated: an
                            // ellipsis is exactly what an impostor host wants,
                            // since `…privasys.org` and `…privasys.org.evil.tld`
                            // would render identically. It wraps instead.
                            wrap
                            mono
                            styles={styles}
                        />
                        <PropRow
                            label={t('attestation.propPublisher')}
                            value={listing?.developer || t('attestation.propPublisherNone')}
                            muted={!listing?.developer}
                            styles={styles}
                        />
                        {workloadHash ? (
                            <PropRow
                                label={t('attestation.propWorkloadHash')}
                                value={truncateHex(workloadHash)}
                                mono
                                selectable
                                styles={styles}
                            />
                        ) : null}
                        {source ? (
                            <PropRow
                                label={t('attestation.propSourceCode')}
                                link={source}
                                styles={styles}
                            />
                        ) : null}
                        {tee ? (
                            <PropRow label={t('attestation.propEnclave')} value={tee} styles={styles} />
                        ) : null}
                        {/* Last row of the summary: the terms the holder is
                            agreeing to sit with the app they are agreeing
                            about, not buried among measurements. */}
                        {listing?.privacy_url ? (
                            <PropRow
                                label={t('attestation.propPrivacy')}
                                link={{ url: listing.privacy_url, label: t('attestation.openLink') }}
                                styles={styles}
                                last
                            />
                        ) : null}
                    </View>

                    {/* The verdict closes the card. One row changes; the rest of
                        the screen stays exactly where it is. */}
                    <RNView
                        style={[
                            styles.verdict,
                            isVerified && styles.verdictOk,
                            isUnreachable && styles.verdictWarn,
                            isInvalid && styles.verdictBad,
                        ]}
                    >
                        <Ionicons
                            name={isVerified ? 'checkmark-circle' : isUnreachable ? 'alert-circle' : 'close-circle'}
                            size={16}
                            color={isVerified ? p.successText : isUnreachable ? p.warnText : p.dangerText}
                        />
                        <Text
                            style={[
                                styles.verdictText,
                                isVerified && { color: p.successText },
                                isUnreachable && { color: p.warnText },
                                isInvalid && { color: p.dangerText },
                            ]}
                        >
                            {isVerified
                                ? t('attestation.verdictVerified')
                                : isUnreachable
                                    ? t('attestation.verdictUnverified')
                                    : t('attestation.verdictFailed')}
                        </Text>
                        {(showChallenge || showRetry) && (
                            <Pressable
                                style={styles.verdictButton}
                                onPress={onChallenge}
                                disabled={challengeInFlight}
                                accessibilityRole="button"
                            >
                                {challengeInFlight ? (
                                    <ActivityIndicator size="small" color={p.infoText} />
                                ) : (
                                    <Text style={styles.verdictButtonText}>
                                        {showRetry ? t('attestation.retryShort') : t('attestation.challengeShort')}
                                    </Text>
                                )}
                            </Pressable>
                        )}
                    </RNView>

                    {/* Explanation of a non-verified verdict, inside the card,
                        directly under the row it explains. */}
                    {(isUnreachable || isInvalid) && (
                        <RNView style={styles.verdictExplain}>
                            <Text style={styles.verdictExplainText} selectable>
                                {isUnreachable
                                    ? verification?.deviceUnattested
                                        ? t('attestation.deviceUnattested')
                                        : verification?.message
                                            ? t('attestation.unreachableWithReason', { reason: verification.message })
                                            : t('attestation.unreachable')
                                    : verification?.message
                                        ? `${t('attestation.failedHint')} (${verification.message})`
                                        : t('attestation.failedHint')}
                            </Text>
                        </RNView>
                    )}

                    {/* How the current trust was established. Small, factual,
                        and only meaningful once the verdict is good. */}
                    {isVerified && verificationLevel ? (
                        <RNView style={styles.verdictExplain}>
                            <Text style={styles.provenance}>
                                {verification?.challenged
                                    ? t('attestation.provenanceChallenged')
                                    : verificationLevel === 'cached-trusted'
                                        ? t('attestation.provenanceCached')
                                        : t('attestation.provenanceFresh')}
                            </Text>
                        </RNView>
                    ) : null}
                </View>

                {/* ── What changed ───────────────────────────────────────── */}
                {isChanged && diff && diff.changes.length > 0 && (
                    <>
                        <Text style={styles.sectionHeader}>{t('attestation.whatChanged')}</Text>
                        <View style={styles.card}>
                            <View style={styles.cardBody}>
                                {diff.changes.map((c) => (
                                    <PropRow
                                        key={c.labelKey}
                                        label={t(c.labelKey)}
                                        value={`${c.previous ? truncateHex(c.previous) : t('attestation.notRecordedLower')} → ${c.current ? truncateHex(c.current) : t('attestation.removed')}`}
                                        mono
                                        wrap
                                        styles={styles}
                                    />
                                ))}
                            </View>
                        </View>
                    </>
                )}

                {/* ── Requested access to your data ──────────────────────── */}
                {hasAttributes && (
                    <>
                        <Text style={styles.sectionHeader}>{t('attestation.dataHeader')}</Text>
                        <Text style={styles.sectionNote}>
                            {t(allRequired ? 'attestation.dataNoteAllRequired' : 'attestation.dataNote', {
                                app: attributes!.appLabel,
                            })}
                        </Text>
                        <View style={styles.card}>
                            <View style={styles.cardBody}>
                                {attributes!.items.map((item, i) => {
                                    const on = item.essential || attributes!.selected.has(item.key);
                                    const full = shownInFull;
                                    return (
                                        <Pressable
                                            key={item.key}
                                            onPress={() => !item.essential && attributes!.onToggle(item.key)}
                                            disabled={item.essential}
                                            accessibilityRole="checkbox"
                                            accessibilityState={{ checked: on, disabled: item.essential }}
                                            accessibilityLabel={item.label}
                                            style={[
                                                styles.attrRow,
                                                i === attributes!.items.length - 1 && styles.rowLast,
                                            ]}
                                        >
                                            <Ionicons
                                                name={
                                                    item.essential
                                                        ? 'checkmark-circle'
                                                        : on
                                                            ? 'checkbox'
                                                            : 'square-outline'
                                                }
                                                size={18}
                                                color={
                                                    item.essential ? p.approve : on ? p.action : p.textMuted
                                                }
                                            />
                                            {/* Label and "required" share one
                                                line: stacking them cost a whole
                                                row of height per attribute and
                                                bought nothing. */}
                                            <View style={styles.attrLabelWrap}>
                                                <Text
                                                    style={[styles.attrLabel, !on && styles.attrLabelOff]}
                                                    numberOfLines={1}
                                                >
                                                    {item.label}
                                                </Text>
                                                {item.essential ? (
                                                    <Text style={styles.attrRequired}>
                                                        {t('attestation.requiredMark')}
                                                    </Text>
                                                ) : null}
                                            </View>
                                            <Text
                                                style={[
                                                    styles.attrValue,
                                                    !item.preview && styles.attrValueNote,
                                                    // Struck through rather than
                                                    // removed: the app asked and
                                                    // the user declined, and both
                                                    // facts belong on screen.
                                                    !on && styles.attrValueOff,
                                                ]}
                                                numberOfLines={full.has(item.key) ? undefined : 1}
                                                onPress={
                                                    item.preview
                                                        ? () => setShownInFull((s) => {
                                                            const n = new Set(s);
                                                            if (n.has(item.key)) n.delete(item.key);
                                                            else n.add(item.key);
                                                            return n;
                                                        })
                                                        : undefined
                                                }
                                                suppressHighlighting
                                            >
                                                {item.preview ?? item.note ?? ''}
                                            </Text>
                                        </Pressable>
                                    );
                                })}
                            </View>
                        </View>
                        <Text style={styles.sectionFootnote}>{t('attestation.dataRemember')}</Text>
                    </>
                )}

                {/* ── Spending your credits ──────────────────────────────── */}
                {spend && (
                    <>
                        <Text style={styles.sectionHeader}>{t('attestation.spendHeader')}</Text>
                        <Text style={styles.sectionNote}>
                            {t('attestation.spendNote', { app: spend.appLabel })}
                        </Text>
                        <View style={styles.card}>
                            <View style={styles.cardBody}>
                                <Pressable
                                    onPress={spend.onToggle}
                                    accessibilityRole="checkbox"
                                    accessibilityState={{ checked: spend.enabled }}
                                    accessibilityLabel={t('attestation.spendAllow', { app: spend.appLabel })}
                                    style={styles.attrRow}
                                >
                                    <Ionicons
                                        name={spend.enabled ? 'checkbox' : 'square-outline'}
                                        size={18}
                                        color={spend.enabled ? p.action : p.textMuted}
                                    />
                                    <View style={styles.attrLabelWrap}>
                                        <Text
                                            style={[styles.attrLabel, !spend.enabled && styles.attrLabelOff]}
                                            numberOfLines={2}
                                        >
                                            {t('attestation.spendAllow', { app: spend.appLabel })}
                                        </Text>
                                    </View>
                                </Pressable>
                                <View style={[styles.attrRow, styles.rowLast, !spend.enabled && { opacity: 0.45 }]}>
                                    <Ionicons name="wallet-outline" size={18} color={p.textMuted} />
                                    <View style={styles.attrLabelWrap}>
                                        <Text style={styles.attrLabel} numberOfLines={1}>
                                            {t('attestation.spendCap')}
                                        </Text>
                                    </View>
                                    <Pressable
                                        onPress={() => spend.enabled && spend.onStep(-1)}
                                        disabled={!spend.enabled}
                                        accessibilityRole="button"
                                        accessibilityLabel={t('attestation.spendCapLower')}
                                        hitSlop={8}
                                    >
                                        <Ionicons name="remove-circle-outline" size={20} color={p.action} />
                                    </Pressable>
                                    <Text style={[styles.attrValue, { minWidth: 96, textAlign: 'center' }]} numberOfLines={1}>
                                        {spend.capLabel}
                                    </Text>
                                    <Pressable
                                        onPress={() => spend.enabled && spend.onStep(1)}
                                        disabled={!spend.enabled}
                                        accessibilityRole="button"
                                        accessibilityLabel={t('attestation.spendCapRaise')}
                                        hitSlop={8}
                                    >
                                        <Ionicons name="add-circle-outline" size={20} color={p.action} />
                                    </Pressable>
                                </View>
                            </View>
                        </View>
                        <Text style={styles.sectionFootnote}>{t('attestation.spendFootnote')}</Text>
                    </>
                )}

                {/* ── This app also uses ─────────────────────────────────── */}
                {dependencies && dependencies.length > 0 && (
                    <>
                        <Text style={styles.sectionHeader}>{t('attestation.dependenciesHeader')}</Text>
                        <View style={styles.card}>
                            <View style={styles.cardBody}>
                                {dependencies.map((d, i) => {
                                    // What the holder can use: which app, which
                                    // version, and whether that build is one
                                    // anybody can look at. Whether this wallet
                                    // has seen it before ("new", "approved") is
                                    // the wallet's bookkeeping, not theirs.
                                    const name = d.named ? d.name : t('attestation.depUnnamed', { id: d.name });
                                    const right = d.status === 'denied'
                                        ? { value: t('attestation.depBadgeDenied') }
                                        : d.published && d.url
                                            ? { link: { url: d.url, label: t('attestation.depPublished') } }
                                            : d.published
                                                ? { value: t('attestation.depPublished') }
                                                : { value: t('attestation.depNotPublished'), muted: true };
                                    return (
                                        <PropRow
                                            key={`${d.name}-${i}`}
                                            label={name}
                                            sublabel={d.label || undefined}
                                            {...right}
                                            last={i === dependencies.length - 1}
                                            styles={styles}
                                        />
                                    );
                                })}
                            </View>
                        </View>
                        <Text style={styles.sectionFootnote}>{t('attestation.dependenciesFootnote')}</Text>
                    </>
                )}

                {/* ── All other details ──────────────────────────────────── */}
                <Text style={styles.sectionHeader}>{t('attestation.otherDetails')}</Text>
                <View style={styles.card}>
                    <View style={styles.cardBody}>
                        {listing?.category ? (
                            <PropRow label={t('attestation.propCategory')} value={listing.category} styles={styles} />
                        ) : null}
                        {/* The release page for the running build: a GitHub
                            release or GHCR package page for a container app,
                            the source commit for a wasm app that has no
                            published package. Calling either a version is true;
                            calling a package page source code would not be,
                            which is why source has its own row above. */}
                        {releases?.workload?.label || releases?.workload?.url ? (
                            <PropRow
                                label={t('attestation.propVersion')}
                                {...(releases.workload?.url
                                    ? {
                                        link: {
                                            url: releases.workload.url,
                                            label: releases.workload.label || t('attestation.openLink'),
                                        },
                                    }
                                    : { value: releases.workload?.label })}
                                styles={styles}
                            />
                        ) : null}
                        {buildRunUrl ? (
                            <PropRow
                                label={t('attestation.propBuildRun')}
                                link={{ url: buildRunUrl, label: t('attestation.openLink') }}
                                styles={styles}
                            />
                        ) : null}
                        {releases?.os?.url ? (
                            <PropRow
                                label={t('attestation.propPlatform')}
                                link={{ url: releases.os.url, label: releases.os.tag || t('attestation.openLink') }}
                                styles={styles}
                            />
                        ) : null}
                        {attestation.attestation_servers_hash ? (
                            <PropRow
                                label={t('attestation.attestationServer')}
                                value={truncateHex(attestation.attestation_servers_hash)}
                                mono
                                styles={styles}
                            />
                        ) : null}
                        {attestation.workload_key_source ? (
                            <PropRow label={t('attestation.keySource')} value={attestation.workload_key_source} styles={styles} />
                        ) : null}
                        {attestation.mrenclave ? (
                            <PropRow label="MRENCLAVE" value={truncateHex(attestation.mrenclave)} mono selectable styles={styles} />
                        ) : null}
                        {attestation.mrsigner ? (
                            <PropRow label="MRSIGNER" value={truncateHex(attestation.mrsigner)} mono selectable styles={styles} />
                        ) : null}
                        {attestation.mrtd ? (
                            <PropRow label="MRTD" value={truncateHex(attestation.mrtd)} mono selectable styles={styles} />
                        ) : null}
                        {/* The GPU, as the attestation service verified it: the
                            device, then whether its firmware and driver match
                            NVIDIA's signed reference values. */}
                        {attestation.gpu ? (
                            <>
                                <PropRow
                                    label={t('attestation.gpu')}
                                    value={t(attestation.gpu.verified ? 'attestation.gpuVerified' : 'attestation.gpuNotVerified')}
                                    styles={styles}
                                />
                                <PropRow
                                    label={t('attestation.gpuMeasurements')}
                                    value={t(
                                        attestation.gpu.measurements_verified
                                            ? 'attestation.gpuMeasurementsMatch'
                                            : 'attestation.gpuMeasurementsNotMatched',
                                    )}
                                    styles={styles}
                                />
                                {attestation.gpu.driver ? (
                                    <PropRow label={t('attestation.gpuDriver')} value={attestation.gpu.driver} mono styles={styles} />
                                ) : null}
                                {attestation.gpu.vbios ? (
                                    <PropRow label={t('attestation.gpuVbios')} value={attestation.gpu.vbios} mono styles={styles} />
                                ) : null}
                                {attestation.gpu.gpu_uuid ? (
                                    <PropRow label={t('attestation.gpuId')} value={attestation.gpu.gpu_uuid} mono selectable styles={styles} />
                                ) : null}
                            </>
                        ) : null}
                        {attestation.workload_config_merkle_root ? (
                            <PropRow
                                label={t('attestation.configRoot')}
                                value={truncateHex(attestation.workload_config_merkle_root)}
                                mono
                                selectable
                                styles={styles}
                            />
                        ) : null}
                        {(attestation.advisory_ids ?? []).map((id) => (
                            <PropRow key={id} label={t('attestation.advisories')} value={id} mono styles={styles} />
                        ))}
                        {(attestation.custom_oids ?? [])
                            .filter((o) => !SUPPRESSED_OIDS.has(o.oid))
                            .map((oid) => (
                                <PropRow
                                    key={oid.oid}
                                    // The native parser labels anything outside
                                    // its table "Unknown", which is a worse row
                                    // than no label at all: it names nothing and
                                    // reads like a fault. The OID number at
                                    // least identifies the extension.
                                    label={!oid.label || oid.label === 'Unknown' ? oid.oid : oid.label}
                                    value={truncateHex(oid.value_hex)}
                                    mono
                                    styles={styles}
                                />
                            ))}
                        {listing?.website_url ? (
                            <PropRow
                                label={t('attestation.propWebsite')}
                                link={{ url: listing.website_url, label: t('attestation.openLink') }}
                                styles={styles}
                            />
                        ) : null}
                        {listing?.support_email ? (
                            <PropRow label={t('attestation.propSupport')} value={listing.support_email} last styles={styles} />
                        ) : null}
                    </View>
                </View>
            </ScrollView>

            {/* Fixed action bar. The proceed action adapts to the verification
                status: Approve when verified, Continue anyway when the service
                was unreachable, and — when the verdict is a definite failure —
                an override buried behind Advanced. */}
            {reviewOnly ? (
                <RNView style={[styles.bottomActions, { paddingBottom: Math.max(insets.bottom, 20) }]}>
                    <RNView style={styles.actions}>
                        <Pressable style={styles.affirmButton} onPress={onReject}>
                            <Text style={styles.affirmButtonText}>{t('common.close')}</Text>
                        </Pressable>
                    </RNView>
                </RNView>
            ) : (
            <RNView style={[styles.bottomActions, { paddingBottom: Math.max(insets.bottom, 20) }]}>
                {isInvalid && (
                    <>
                        <Pressable style={styles.advancedToggle} onPress={() => setAdvancedOpen((o) => !o)}>
                            <Text style={styles.advancedToggleText}>{t('attestation.advanced')}</Text>
                            <Text style={styles.advancedToggleIcon}>{advancedOpen ? '▲' : '▼'}</Text>
                        </Pressable>
                        {advancedOpen && (
                            <View style={styles.advancedBox}>
                                <Text style={styles.advancedWarning}>{t('attestation.advancedWarning')}</Text>
                                <Pressable style={styles.dangerButton} onPress={onApprove}>
                                    <Text style={styles.dangerButtonText}>{t('attestation.connectAnyway')}</Text>
                                </Pressable>
                            </View>
                        )}
                    </>
                )}
                <RNView style={styles.actions}>
                    <Pressable style={styles.declineButton} onPress={onReject}>
                        <Text style={styles.declineButtonText}>
                            {isInvalid ? t('common.cancel') : t('attestation.reject')}
                        </Text>
                    </Pressable>
                    {isUnreachable ? (
                        <Pressable style={[styles.affirmButton, styles.continueButton]} onPress={onApprove}>
                            <Text style={styles.doneButtonText}>{t('attestation.continueAnyway')}</Text>
                        </Pressable>
                    ) : !isInvalid ? (
                        <Pressable style={styles.affirmButton} onPress={onApprove}>
                            <Text style={styles.affirmButtonText}>
                                {isChanged
                                    ? diff
                                        ? t('attestation.approveChanges')
                                        : t('attestation.trustAnyway')
                                    : t('attestation.approve')}
                            </Text>
                        </Pressable>
                    ) : null}
                </RNView>
            </RNView>
            )}
        </RNView>
    );
}

/**
 * One properties row: label left, value right.
 *
 * `wrap` is for values where an ellipsis would lose information that matters —
 * the address above all, where a truncated hostname is precisely what an
 * impostor would want.
 */
function PropRow({
    label,
    sublabel,
    value,
    link,
    mono,
    wrap,
    muted,
    selectable,
    last,
    styles,
}: {
    label: string;
    /** Second line under the label, for a version or a qualifier. */
    sublabel?: string;
    value?: string;
    link?: { url: string; label: string };
    mono?: boolean;
    wrap?: boolean;
    muted?: boolean;
    selectable?: boolean;
    last?: boolean;
    styles: ReturnType<typeof makeStyles>;
}) {
    if (!value && !link) return null;
    const body: ReactNode = link ? (
        <ExternalLink href={link.url}>
            <Text style={[styles.propValue, styles.propLink]} numberOfLines={1}>
                {link.label} ↗
            </Text>
        </ExternalLink>
    ) : (
        <Text
            style={[
                styles.propValue,
                mono && styles.propMono,
                muted && styles.propMuted,
                wrap && styles.propWrap,
            ]}
            numberOfLines={wrap ? undefined : 1}
            selectable={selectable}
        >
            {value}
        </Text>
    );
    return (
        <View style={[styles.propRow, last && styles.rowLast]}>
            <View style={styles.propLabelWrap}>
                <Text style={styles.propLabel}>{label}</Text>
                {sublabel ? <Text style={styles.propSublabel}>{sublabel}</Text> : null}
            </View>
            <View style={styles.propValueWrap}>{body}</View>
        </View>
    );
}

// The task look (components/task-styles) for the screen and its buttons,
// with what only this view has.
const makeStyles = (p: Palette) => ({ ...taskStyles(p), ...StyleSheet.create({
    header: {
        backgroundColor: p.green,
        paddingHorizontal: 20,
        paddingBottom: 20,
        borderBottomLeftRadius: 28,
        borderBottomRightRadius: 28,
    },
    headerTitle: { fontSize: 22, fontWeight: '700', color: '#FFFFFF', letterSpacing: -0.4 },

    scroll: { flex: 1 },
    content: { paddingHorizontal: 20, paddingTop: 18 },

    warningBanner: {
        backgroundColor: p.warnBg,
        borderWidth: StyleSheet.hairlineWidth,
        borderColor: p.warnBorder,
        borderRadius: 10,
        padding: 12,
        marginBottom: 14,
    },
    warningText: { color: p.warnText, fontSize: 13, lineHeight: 19, backgroundColor: 'transparent' },

    // Room to breathe on both sides: this sentence is the whole request, and
    // it was reading as a caption wedged under the header.
    ask: { fontSize: 17, lineHeight: 26, color: p.textSecondary, marginTop: 10, marginBottom: 26 },
    askApp: { fontWeight: '700', color: p.textPrimary },

    card: {
        backgroundColor: p.card,
        borderRadius: 12,
        borderWidth: StyleSheet.hairlineWidth,
        borderColor: p.border,
        overflow: 'hidden',
    },
    cardBody: { paddingHorizontal: 14, backgroundColor: 'transparent' },

    propRow: {
        flexDirection: 'row',
        alignItems: 'flex-start',
        gap: 12,
        paddingVertical: 10,
        borderBottomWidth: StyleSheet.hairlineWidth,
        borderBottomColor: p.border,
        backgroundColor: 'transparent',
    },
    rowLast: { borderBottomWidth: 0 },
    propLabelWrap: { flexShrink: 0, backgroundColor: 'transparent' },
    propLabel: { fontSize: 13, color: p.textSecondary },
    propSublabel: { fontSize: 11, color: p.textMuted, marginTop: 1 },
    propValueWrap: { flex: 1, alignItems: 'flex-end', backgroundColor: 'transparent' },
    propValue: { fontSize: 13, color: p.textPrimary, fontWeight: '500', textAlign: 'right' },
    propMono: { fontSize: 12, fontWeight: '400' },
    propMuted: { color: p.textMuted, fontWeight: '400' },
    propWrap: { fontSize: 12 },
    propLink: { color: p.action, fontWeight: '400' },

    verdict: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 8,
        paddingHorizontal: 14,
        paddingVertical: 11,
        borderTopWidth: StyleSheet.hairlineWidth,
        borderTopColor: p.border,
    },
    verdictOk: { backgroundColor: p.successBg, borderTopColor: p.successBorder },
    verdictWarn: { backgroundColor: p.warnBg, borderTopColor: p.warnBorder },
    verdictBad: { backgroundColor: p.dangerBg, borderTopColor: p.dangerBorder },
    verdictText: { flex: 1, fontSize: 13, fontWeight: '600' },
    verdictButton: {
        borderWidth: StyleSheet.hairlineWidth,
        borderColor: p.infoBorder,
        backgroundColor: p.card,
        borderRadius: 14,
        paddingHorizontal: 11,
        paddingVertical: 5,
        minWidth: 62,
        alignItems: 'center',
    },
    verdictButtonText: { fontSize: 12, fontWeight: '700', color: p.infoText },
    verdictExplain: {
        paddingHorizontal: 14,
        paddingVertical: 9,
        borderTopWidth: StyleSheet.hairlineWidth,
        borderTopColor: p.border,
        backgroundColor: p.cardAlt,
    },
    verdictExplainText: { fontSize: 12, lineHeight: 18, color: p.textSecondary },
    provenance: { fontSize: 11.5, color: p.infoText, fontWeight: '500' },

    sectionHeader: {
        fontSize: 12,
        fontWeight: '700',
        letterSpacing: 0.6,
        textTransform: 'uppercase',
        color: p.textMuted,
        marginTop: 22,
        marginBottom: 8,
    },
    sectionNote: { fontSize: 12.5, lineHeight: 18, color: p.textSecondary, marginTop: -4, marginBottom: 9 },
    sectionFootnote: { fontSize: 11.5, lineHeight: 17, color: p.textMuted, marginTop: 8 },

    attrRow: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 10,
        paddingVertical: 11,
        borderBottomWidth: StyleSheet.hairlineWidth,
        borderBottomColor: p.border,
    },
    attrLabelWrap: {
        flexShrink: 0,
        flexDirection: 'row',
        alignItems: 'baseline',
        gap: 6,
        backgroundColor: 'transparent',
    },
    attrLabel: { fontSize: 13, color: p.textPrimary },
    attrLabelOff: { color: p.textMuted },
    attrRequired: { fontSize: 10, color: p.textMuted, letterSpacing: 0.3 },
    attrValue: { flex: 1, fontSize: 12.5, color: p.textPrimary, fontWeight: '500', textAlign: 'right' },
    attrValueNote: { color: p.textSecondary, fontWeight: '400', fontSize: 11.5 },
    attrValueOff: { color: p.textMuted, textDecorationLine: 'line-through' },

    bottomActions: {
        paddingHorizontal: 20,
        paddingTop: 14,
        backgroundColor: p.screenBg,
        borderTopWidth: StyleSheet.hairlineWidth,
        borderTopColor: p.border,
    },
    // Continue when the service could not be reached: the affirm button in
    // the warning colour, with white text.
    continueButton: { backgroundColor: p.warnText },

    advancedToggle: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 6,
        paddingVertical: 10,
    },
    advancedToggleText: { fontSize: 13, fontWeight: '500', color: p.textSecondary },
    advancedToggleIcon: { fontSize: 10, color: p.textMuted },
    advancedBox: {
        backgroundColor: p.dangerBg,
        borderRadius: 10,
        padding: 14,
        marginBottom: 12,
        gap: 10,
    },
    advancedWarning: { fontSize: 12.5, lineHeight: 18, color: p.dangerText, backgroundColor: 'transparent' },
    dangerButton: { paddingVertical: 12, borderRadius: 10, alignItems: 'center', backgroundColor: p.danger },
    dangerButtonText: { fontSize: 14, fontWeight: '600', color: '#FFFFFF' },
}) });
