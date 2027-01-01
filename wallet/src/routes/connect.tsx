// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Connect flow — the core authentication journey:
 * 1. Ask privasys.id what the scanned or pushed request is (resolveSignIn)
 * 2. RA-TLS attestation verification
 * 3. FIDO2 registration or authentication
 * 4. Relay session token to browser via broker
 *
 * Entry points pass `source`: `qr` when the holder scanned the code, `push`
 * when they opened a notification. Which screen a request shows before its
 * ceremony is decided in one place, signInGate (services/connect-flow.ts).
 */

import { useCameraPermissions } from 'expo-camera';
import * as Clipboard from 'expo-clipboard';
import { useRouter, useLocalSearchParams } from 'expo-router';
import { useIsFocused } from '@react-navigation/native';
import { useState, useEffect, useCallback, useMemo, useReducer, useRef } from 'react';
import {
    StyleSheet,
    Pressable,
    ActivityIndicator,
    Modal,
    ScrollView,
    View as RNView,
    TextInput,
    Alert,
} from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import Ionicons from '@expo/vector-icons/Ionicons';
import { sha256 } from '@/services/crypto';
import { bytesToHex } from '@/utils/encoding';
import * as Crypto from 'expo-crypto';

import { buildErrorReport } from '@/utils/logs';
import { appName } from '@/utils/app-name';
import { appNameOrHost } from '@/utils/hidden-chars';
import { usePendingSignInsStore } from '@/stores/pendingSignIns';
import { freshBiometric } from '@/services/biometrics';
import { sendErrorReport, ReportSendError, REPORT_INBOX, type ReportFailure } from '@/services/error-report';

import { AttributeAcquisitionStep } from '@/components/connect/AttributeAcquisitionStep';
import { PresenceSelfieStep } from '@/components/connect/PresenceSelfieStep';
import { RefusedStep } from '@/components/connect/RefusedStep';
import { OwnPasskeysNote } from '@/components/connect/OwnPasskeysNote';
import { RequestFacts } from '@/components/connect/RequestFacts';
import { SignInStep } from '@/components/connect/SignInStep';
import { FirstConnectExplainer } from '@/components/FirstConnectExplainer';
import { Text, View, usePalette, type Palette } from '@/components/Themed';
import { useExpoPushToken } from '@/hooks/useExpoPushToken';
import { NOT_ATTESTED, useAttestationStep, type Attested } from '@/hooks/useAttestationStep';
import { getAttestationServerToken } from '@/services/app-attest';
import { inspectAttestation, attestEnclave, hasGpu, isAttestableHost } from '@/services/attestation';
import { appIdFromOids } from '@/services/release-provenance';
import { recordDeclaredDependencies } from '@/services/dependency-consent';
import { fetchStoreListing, type StoreListing } from '@/services/store-listing';
import {
    completeAttributeApproval,
    resolveStepUpCredential,
} from '@/services/attribute-approval-api';
import {
    handleForNewCredential,
    IDP_HOST,
    isRecoveryRequired,
    protectIdentity,
    enrolIdentity,
    serverIdOf,
    syncIdentityIndex,
} from '@/services/identities';
import { credentialForSignIn, notifiedIdentity } from '@/services/notified-sign-in-state';
import { issueEncAuthForSignIn, NotThisSession } from '@/services/encauth';
import { CREDITS_PER_GBP, formatCap, grantSpendConsent, startingSpendCap } from '@/services/spend-api';
import { bindSpendConsent } from '@/services/spend-binding';
import * as fido2 from '@/services/fido2';
import { attributeLabel, profileName, selfAssertedValue } from '@/services/attributes';
import {
    buildConsentPlan,
    defaultConsentSelection,
    getMissingAttributes,
    getRequiredMissing,
    presenceOutcome,
    PRESENCE_KEY,
    type SignInConsentItem,
} from '@/services/sign-in-attributes';
import { resolveRequestedAttributes } from '@/services/sign-in-disclosure';
import {
    flow,
    flowReducer,
    INITIAL_FLOW,
    type AcquisitionResume,
    type Continuation,
    type PlainStep,
    decisionSlot,
    signInGate,
} from '@/services/connect-flow';
import { answerSignInScreen, commitSignInConsent, rememberedConsent } from '@/services/sign-in-consent';
import { chosenClaimValues, preparePresentation, sendPresentation } from '@/services/sign-in-presentation';
import { signsSilently } from '../../modules/native-keys/src/signing-window';
import { readSignInPayload, type QRPayload, type SealedExtraApp } from '@/services/sign-in-payload';
import { RequestRefused, resolveSignIn, voucherCardNeeded } from '@/services/sign-in-request';
import {
    finishSignIn,
    recordCeremonyTrace,
    warmWalletAttestation,
    type NewCredential,
    type SignInFinish,
} from '@/services/sign-in-finish';
import { whenUnlocked } from '@/stores/app-lock';
import { useAuthStore } from '@/stores/auth';
import { useProfileStore } from '@/stores/profile';
import { notify } from '@/stores/notice';
import { useSettingsStore } from '@/stores/settings';
import { useTrustedAppsStore } from '@/stores/trusted-apps';

import type { AttestationResult } from '../../modules/native-ratls/src/NativeRaTls.types';
import { AttestationView } from '@/components/AttestationView';
import { MONO } from '@/constants/fonts';

/**
 * Derive a stable hex digest over the verified attestation. This is the
 * `quote_hash` claim the wallet binds into the WebAuthn challenge — the
 * IdP echoes it through into the issued JWT so a relying party can
 * cryptographically check it picked the enclave the wallet attested.
 *
 * Mirror of any downstream verifier that recomputes the same digest
 * from its own AttestationResult.
 */
function deriveQuoteHash(att: AttestationResult): string {
    const fields: string[] = [
        att.tee_type ?? '',
        att.mrenclave ?? '',
        att.mrsigner ?? '',
        att.mrtd ?? '',
        att.workload_code_hash ?? '',
        att.workload_config_merkle_root ?? '',
        att.attestation_servers_hash ?? '',
    ];
    return bytesToHex(sha256(new TextEncoder().encode(fields.join(':'))));
}

/** How long after the QR was read the sign-in it carries can still finish:
 *  privasys.id keeps an authorize session for five minutes. */
const SIGN_IN_WINDOW_MS = 4 * 60 * 1000;

/**
 * Route wrapper: remount the flow whenever the connection payload changes.
 *
 * A deep link / scan can deliver NEW params to an ALREADY-MOUNTED connect
 * screen (expo-router updates params in place when the route matches an
 * existing instance). The flow below is one-shot by design (hasStarted ref +
 * dozens of ceremony state vars), so without this key it silently ignored the
 * new payload and re-ran the PREVIOUS session — observed live 2026-08-01:
 * three wallet approvals all completed the same stale IdP session while the
 * CLI polled fresh device codes forever. Keying by payload resets the whole
 * ceremony state atomically instead of hand-resetting each state var.
 */
export default function ConnectScreen() {
    const routeParams = useLocalSearchParams<{ payload?: string }>();
    return <ConnectFlow key={routeParams.payload ?? ''} />;
}

/** What the approval card said about spending when the holder tapped Approve. */
interface SpendChoice {
    request: QRPayload;
    on: boolean;
    /** Credits a month; 0 is no cap. */
    cap: number;
}

/** The steps a sign-in ends at. */
const ENDED_STEPS = new Set<string>(['done', 'presence-failed', 'refused', 'error']);

function ConnectFlow() {
    const router = useRouter();
    const { t } = useTranslation();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const params = useLocalSearchParams<{
        payload?: string; // JSON-encoded QRPayload
        source?: 'qr' | 'push'; // How the flow was initiated
        pending?: string; // The kept sign-in this screen answers (stores/pendingSignIns)
    }>();
    const isFromPush = params.source === 'push';
    const pushToken = useExpoPushToken();

    // Stores
    const { getCredentialForRp, setUnlocked } = useAuthStore();
    /**
     * The passkey a sign-in runs with. A sign-in privasys.id notified this
     * phone of is for one identity, the one whose key opened its push: only
     * that identity's passkey, whatever the holder chose for the site, and
     * none when this phone does not hold it (privasys.id would end it).
     */
    const credentialFor = useCallback(
        (p: { rpId: string; sessionId?: string }) =>
            credentialForSignIn(useAuthStore.getState().credentials, p, serverIdOf, getCredentialForRp),
        [getCredentialForRp],
    );
    const { addOrUpdate: addTrustedApp } = useTrustedAppsStore();
    const { gracePeriodSec } = useSettingsStore();
    const verificationMode = useSettingsStore((s) => s.verificationMode);
    const seenFirstConnect = useSettingsStore((s) => s.seenFirstConnect);
    const setSeenFirstConnect = useSettingsStore((s) => s.setSeenFirstConnect);
    // Zero trusted apps means this wallet has never admitted anything, so the
    // approval about to be shown is the user's first. Counted rather than
    // inferred from the flag alone: a wallet restored onto a new device has
    // apps but no settings, and re-explaining to that user is harmless.
    const trustedAppCount = useTrustedAppsStore((s) => s.apps.length);
    const profile = useProfileStore((s) => s.profile);

    // The flow's step, and what a step waiting on the holder resumes.
    const [flowState, dispatch] = useReducer(flowReducer, INITIAL_FLOW);
    const step = flowState.step;
    const setStep = useCallback((next: PlainStep) => dispatch(flow.go(next)), []);
    const fail = useCallback((message: string) => dispatch(flow.fail(message)), []);

    // A sign-in kept for Access is forgotten once it ends here: signed in,
    // refused or failed. Leaving it for another screen keeps it.
    const pendingId = params.pending;
    useEffect(() => {
        if (!pendingId || !ENDED_STEPS.has(step)) return;
        const pending = usePendingSignInsStore.getState();
        if (step === 'done') pending.signedIn(pendingId);
        else pending.forget(pendingId);
    }, [pendingId, step]);

    // Signed in: no page to say so. Home, with the message strip. Only while
    // this screen is the one in front: a notification may have opened another
    // screen over it (an approval), and replacing the route then would take
    // the holder off what they are looking at. It goes home when they return.
    const focused = useIsFocused();
    const announcedRef = useRef(false);
    useEffect(() => {
        if (step !== 'done') return;
        if (!announcedRef.current) {
            announcedRef.current = true;
            notify(t('connect.connected'), t('connect.connectedBody'));
        }
        if (focused) router.replace('/(tabs)');
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [step, focused]);
    const [reportOpen, setReportOpen] = useState(false);
    // The attestation step: what was attested, how, and what the approval
    // screen shows about it. Sign-in steps take what they need of it as an
    // argument, so one started in the same tick as the attestation reads the
    // value it was handed rather than state React has not committed.
    const attestStep = useAttestationStep();
    const { attested, attestationChanged } = attestStep;
    const [qr, setQr] = useState<QRPayload | null>(null);
    const [isTrusted, setIsTrusted] = useState(false);
    const hasStarted = useRef(false);
    /** The request as it came, for "Try again". */
    const requestRef = useRef<QRPayload | null>(null);

    // Sign-in consent: what the consent screen shows, which rows are on, and
    // the approved set the disclosure step is filtered by.
    const [consentItems, setConsentItems] = useState<SignInConsentItem[]>([]);
    const [consentSelected, setConsentSelected] = useState<Set<string>>(new Set());
    // "Always share" is the holder's choice: off until they switch it on.
    const [consentRemember, setConsentRemember] = useState(false);
    // Spend consent: whether the holder lets this app spend their credits,
    // and under what monthly cap (credits). Seeded from the payload's ask, and
    // for the card only: what is recorded is the choice taken at Approve.
    const [spendOn, setSpendOn] = useState(false);
    const [spendCap, setSpendCap] = useState(0);
    const spendChoice = useRef<SpendChoice | null>(null);
    /** The cap the holder allowed `payload`'s app to spend under, or null when they did not. */
    const allowedSpend = (payload: QRPayload): number | null => {
        const c = spendChoice.current;
        return c?.request === payload && payload.spend && c.on ? c.cap : null;
    };
    useEffect(() => {
        if (qr?.spend) {
            setSpendOn(true);
            setSpendCap(startingSpendCap(qr.spend));
        } else {
            setSpendOn(false);
        }
    }, [qr]);
    /** The set gating this sign-in's disclosures, once the gate has decided it. */
    const approvedAttrsRef = useRef<Set<string> | null>(null);
    /** The values the holder chose to share for an F5 request's claims, from the profile as it is now. */
    const chosenForPresentation = (request: NonNullable<QRPayload['presentationRequest']>) => {
        const profile = useProfileStore.getState().profile;
        return chosenClaimValues(request, approvedAttrsRef.current, (claim) => (profile ? selfAssertedValue(profile, claim) : undefined));
    };
    /**
     * The set the app approval screen committed, once the holder has approved
     * it there. That screen decided the request in full, so the gate lets the
     * ceremony run without a second screen (signInGate's `decided`). Used
     * once, and cleared whenever the flow starts (see decisionSlot).
     */
    const decided = useRef(decisionSlot()).current;
    /** The remembered decision the sign-in screen opened with, if any. */
    const rememberedRef = useRef<Set<string> | null>(null);
    /** Public store listing for the app being approved, when it published one. */
    const [listing, setListing] = useState<StoreListing | null>(null);
    // For the ceremony, whose callbacks may be older than the answer.
    const storeNameRef = useRef<string | undefined>(undefined);
    // Fresh-presence ceremony (holder_present): selfie captured in-flow, then
    // matched in-enclave against the committed document portrait. The selfie
    // lives only in this ref for the duration of the ceremony.
    const selfieRef = useRef<string | null>(null);
    // Read from the start of the flow, so the status is known by the time the
    // selfie step shows.
    const [selfiePermission, requestSelfiePermission] = useCameraPermissions();
    /** When the QR was read: its privasys.id session expires five minutes on. */
    const qrReadAt = useRef(0);

    // Parse QR payload
    useEffect(() => {
        if (hasStarted.current) return;
        hasStarted.current = true;

        let parsed: QRPayload;
        try {
            if (params.payload) {
                parsed = readSignInPayload(params.payload);
            } else {
                fail(t('connect.noPayload'));
                return;
            }
        } catch {
            fail(t('connect.invalidPayload'));
            return;
        }

        requestRef.current = parsed;
        void open(parsed);
    }, []);

    /**
     * Find out what the request is, then start. Nothing of the request is shown
     * or done before this: see resolveSignIn. "Try again" comes back here.
     */
    const open = async (request: QRPayload) => {
        setStep('loading');
        let payload: QRPayload;
        try {
            payload = await resolveSignIn(request);
        } catch (e) {
            console.warn('[CONNECT] the request was not opened:', e instanceof Error ? e.message : e);
            dispatch(flow.refuse(e instanceof RequestRefused ? e.reason : 'failed'));
            return;
        }
        // Never the payload itself: it can carry disclosure vouchers, a step-up
        // capability and the browser's address, and the log is kept on disk.
        console.log(
            `[CONNECT] request: mode=${payload.mode ?? 'default'} app=${payload.appName ?? '-'} rpId=${payload.rpId} ` +
                `appHost=${payload.appHost ?? '-'} attributes=${payload.requestedAttributes?.length ?? 0}`,
        );
        qrReadAt.current = Date.now();
        setQr(payload);
        await startFlow(payload);
    };

    const startFlow = useCallback(
        async (payload: QRPayload) => {
            setStep('verifying');
            // Nothing decided for an earlier request, or an earlier try of this
            // one, carries over: each starts with nothing approved.
            decided.clear();
            spendChoice.current = null;
            rememberedRef.current = null;
            approvedAttrsRef.current = null;
            // A code scanned with the phone's camera opens a locked wallet:
            // nothing is signed behind the lock.
            await whenUnlocked();
            attestStep.reset();
            // Attribute step-up (push): consent on the DELTA plus one bound
            // signature. The ceremony host is the IdP (no enclave to attest)
            // and the browser's authorize session completes via its own
            // status poll, so none of the attestation / relay machinery
            // below applies.
            if (payload.mode === 'attribute-step-up') {
                attestStep.markNonEnclave();
                await startStepUp(payload);
                return;
            }
            // The relying-party app the user is actually signing into is
            // `payload.rpId` (e.g. `lightpanda.apps.test.privasys.org`).
            // `payload.origin` is the FIDO2 ceremony host (the IdP at
            // `privasys.id`) — attesting it would just measure the IdP,
            // not the enclave that holds the user's data, so it is
            // explicitly NOT what we want here.
            //
            // In session-relay mode the AI app host is set on `appHost`;
            // we keep that as the attestation target because the sealed
            // CBOR transport terminates there even when `rpId` points at
            // a generic IdP scope. Without an `appHost` we fall back to
            // `rpId`.
            const attestationTarget =
                (payload.mode === 'session-relay' || payload.mode === 'voucher-only') && payload.appHost
                    ? payload.appHost
                    : payload.rpId;

            /**
             * Sign in with no enclave in the picture: an ordinary FIDO2 RP.
             *
             * Reached two ways. A host the wallet knows cannot be attested
             * (the rule is the hostname, see isAttestableHost), and a host that
             * could have presented measurements and did not.
             */
            const proceedWithoutAttestation = async () => {
                attestStep.markNonEnclave();
                const credential = credentialFor(payload);
                if (!credential && notifiedIdentity(payload.sessionId)) {
                    fail(t('connect.credentialNotHeld'));
                    return;
                }
                if (credential) setIsTrusted(true);
                await gateThen(payload, null, () =>
                    credential
                        ? doAuthenticate(payload, NOT_ATTESTED, credential.keyAlias, credential.credentialId, credential.serverRpId)
                        : doRegister(payload, NOT_ATTESTED),
                );
            };

            // RA-TLS v2 asks the caller to state whether it expects an attested
            // peer before it connects, so the decision happens here rather than
            // by inspecting a certificate and seeing what came back. Under v1
            // the wallet attested every target: a non-enclave simply returned a
            // quote-less certificate and the flow carried on. v2 refuses that
            // handshake outright, which is what broke CLI sign-in with
            // "invalid peer certificate: UnknownIssuer" against privasys.id.
            //
            // The identity provider is not an enclave and never was. Inspecting
            // it proved nothing then and cannot now.
            if (!isAttestableHost(attestationTarget)) {
                console.log(`[CONNECT] ${attestationTarget} is not an enclave host — signing in without attestation`);
                if (payload.mode === 'session-relay' || payload.mode === 'voucher-only') {
                    // These bind the FIDO2 challenge to quote_hash, so there is
                    // nothing to bind to. Fail rather than downgrade silently.
                    throw new Error(
                        `${attestationTarget} is not an attestable host. ` +
                        `Session-relay sign-in requires an enclave.`
                    );
                }
                await proceedWithoutAttestation();
                return;
            }
            console.log(`[CONNECT] startFlow — verifying attestation for ${attestationTarget}` +
                (attestationTarget !== payload.origin ? ` (fido2 origin=${payload.origin})` : ''));
            try {
                const outcome = await attestStep.attest(payload, attestationTarget);
                if (outcome.kind === 'non-enclave') {
                    await proceedWithoutAttestation();
                    return;
                }
                if (outcome.kind === 'unverified') {
                    setStep('attestation');
                    return;
                }
                const { attested, cachedMatch, trustedApp } = outcome;

                if (cachedMatch) {
                    setIsTrusted(true);
                    // Voucher-only re-approvals have their OWN ceremony (FIDO2,
                    // then the enclave bootstrap, then the EncAuth voucher
                    // upload). A plain doAuthenticate here would complete FIDO2
                    // and drop the voucher, leaving the browser polling the IdP
                    // for a voucher that never arrives, and a change that moves
                    // only the RTMRs keeps cachedMatch true.
                    if (payload.mode === 'voucher-only') {
                        // Asking to spend, or asked from another site's page:
                        // the card says so, even for an app already trusted.
                        if (voucherCardNeeded(payload)) {
                            setStep('attestation');
                            return;
                        }
                        await gateThen(payload, attested.result, () => doVoucherOnly(payload, attested.result));
                        return;
                    }
                    const credential = credentialFor(payload);
                    if (credential) {
                        await gateThen(payload, attested.result, () =>
                            doAuthenticate(payload, attested, credential.keyAlias, credential.credentialId, credential.serverRpId),
                        );
                        return;
                    }
                    setStep('attestation');
                    return;
                }

                if (trustedApp) {
                    setStep('attestation-changed');
                    return;
                }

                // New app — show full attestation details so the user can
                // approve. The "fresh-as-verified" badge surfaced in
                // AttestationView is the user-visible signal that the
                // attestation server confirmed the quote.
                //
                // First approval this wallet has ever been asked for: explain
                // what just happened before asking them to act on it. Only on
                // this clean path — the explainer says "your wallet checked
                // the app", which must never precede a check we could not
                // complete, so the unreachable/invalid branches above go
                // straight to the verdict.
                if (trustedAppCount === 0 && !seenFirstConnect) {
                    setStep('explainer');
                    return;
                }
                setStep('attestation');
            } catch (e: any) {
                console.error(`[CONNECT] attestation FAILED:`, e.message, e);
                fail(`Attestation verification failed: ${e.message}`);
            }
        },
        [attestStep.attest, attestStep.reset, attestStep.markNonEnclave, credentialFor, gracePeriodSec, trustedAppCount, seenFirstConnect]
    );

    /** Interpose the fresh-presence ceremony when the approved set includes
     *  holder_present: a selfie is required EVERY time (that is the point —
     *  a remembered consent never skips the live check), so route through the
     *  selfie step before the continuation runs. */
    const runWithPresence = useCallback(
        async (approved: Set<string>, cont: () => Promise<void>) => {
            if (approved.has(PRESENCE_KEY)) {
                selfieRef.current = null;
                dispatch(flow.askSelfie(cont));
                return;
            }
            await cont();
        },
        [],
    );

    /** Choose the terminal screen from the presence result: a passed/absent
     *  presence lands on the normal "Connected" success; a FAILED live check
     *  (the v0.6.0 signed failure receipt) lands on an honest "couldn't confirm
     *  it's you" screen instead of a misleading green. The sign-in itself still
     *  completed and the truthful receipt was already relayed to the relying
     *  party — this only fixes what the USER is shown. Returns true when it
     *  routed to the failure screen (so the caller skips the auto-return). */
    const routeTerminal = useCallback(
        (payload: QRPayload, attributes?: Record<string, string>): boolean => {
            const po = presenceOutcome(payload, attributes, !!selfieRef.current);
            if (po === 'failed-retryable' || po === 'failed-final') {
                dispatch(flow.presenceFailed(po === 'failed-retryable'));
                return true;
            }
            setStep('done');
            return false;
        },
        [],
    );

    /**
     * The gate every ceremony runs behind: authenticate, register, the
     * voucher-only extension and the step-up approval, on every path. It is
     * the only route to them (see the source test in sign-in-gate.test.ts).
     *
     * signInGate decides; this applies it. Proceeding sets the set that gates
     * the disclosures and runs the presence selfie when it is approved (a
     * remembered decision never skips the live check). Otherwise the sign-in
     * screen opens, and the ceremony waits there for the holder's approval:
     * Deny, back, or leaving the screen never runs it and records nothing.
     *
     * Reads the stores, and takes the attestation the sign-in runs against as
     * an argument, rather than closing over either, so it is a STABLE callback
     * safe to call from startFlow (running before React commits the
     * attestation).
     */
    const gateThen = useCallback(
        async (payload: QRPayload, att: AttestationResult | null, cont: () => Promise<void>) => {
            // A voucher-only extension discloses nothing: no data on its screen.
            const plan = payload.mode === 'voucher-only'
                ? []
                : buildConsentPlan(payload, useProfileStore.getState().profile);
            const outcome = signInGate({
                fromPush: isFromPush,
                silent: signsSilently,
                agent: !!payload.requestedBy,
                // A usage dashboard sign-in always shows its card, as a device one does.
                device: payload.device === true || !!payload.insightsCard,
                ownPasskeys: payload.ownPasskeys === true,
                decided: decided.take(),
                planSize: plan.length,
                remembered: () => rememberedConsent(payload, att, plan),
            });
            if (outcome.kind === 'proceed') {
                approvedAttrsRef.current = outcome.approved;
                await runWithPresence(outcome.approved, cont);
                return;
            }
            rememberedRef.current = rememberedConsent(payload, att, plan);
            setConsentItems(plan);
            setConsentSelected(defaultConsentSelection(plan, payload, att));
            setConsentRemember(false);
            dispatch(flow.askSignIn(cont));
        },
        [],
    );
    /**
     * The approval screen is the consent gate, so its checklist must exist
     * before the user can approve. Seeded on entry to either approval step,
     * with the same defaults the standalone consent screen would have used.
     *
     * Skipped for voucher-only (no disclosure at all) and attribute step-up
     * (which gates the DELTA on its own screen and merges with the standing
     * grant; running it here would write the delta as if it were the whole).
     */
    const attributesGated =
        !!qr && qr.mode !== 'voucher-only' && qr.mode !== 'attribute-step-up';

    useEffect(() => {
        if (!qr || !attributesGated) return;
        if (step !== 'attestation' && step !== 'attestation-changed') return;
        const plan = buildConsentPlan(qr, useProfileStore.getState().profile);
        setConsentItems(plan);
        setConsentSelected(defaultConsentSelection(plan, qr, attested.result));
        // Seeded on entering the step only: a challenge that re-verifies the
        // enclave on screen must not reset the holder's ticks.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [step, qr, attributesGated]);

    /**
     * Who is asking, from the public store. Best-effort and unauthenticated;
     * a null result is a real answer ("this app published no listing") that the
     * approval screen states rather than papering over with a DNS fragment.
     *
     * Keyed on the APP host, not the FIDO2 rpId: an IdP-brokered ceremony has
     * rpId=privasys.id for every client, and looking that up would name the
     * identity provider instead of the app the user is connecting to.
     */
    useEffect(() => {
        const host = qr?.appHost ?? qr?.rpId;
        if (!host || (step !== 'attestation' && step !== 'attestation-changed')) return;
        let live = true;
        void fetchStoreListing(host).then((l) => {
            storeNameRef.current = l?.name || undefined;
            if (live) setListing(l);
        });
        return () => {
            live = false;
        };
    }, [step, qr?.appHost, qr?.rpId]);

    /**
     * The holder approved the sign-in screen: record what it decided (see
     * answerSignInScreen), then run the waiting ceremony with that set gating
     * every disclosure. The only place the sign-in screen records anything.
     */
    const handleSignInApprove = useCallback(async (next: Continuation) => {
        if (!qr) return;
        const approved = answerSignInScreen({
            payload: qr,
            att: attested.result,
            items: consentItems,
            selected: consentSelected,
            remember: consentRemember,
            remembered: rememberedRef.current,
        });
        approvedAttrsRef.current = approved;
        await runWithPresence(approved, next);
    }, [qr, attested, consentItems, consentSelected, consentRemember, runWithPresence]);

    const toggleConsentAttr = useCallback((key: string) => {
        setConsentSelected((prev) => {
            const next = new Set(prev);
            if (next.has(key)) next.delete(key);
            else next.add(key);
            return next;
        });
    }, []);

    /** The presence selfie is taken: resume the sign-in continuation. */
    const handleSelfieCaptured = useCallback(async (next: Continuation, selfieBase64: string) => {
        selfieRef.current = selfieBase64;
        await next();
    }, []);

    /** User declined the live check: drop holder_present (the relying party
     *  sees the absence and applies its own policy) and continue signing in. */
    const handleSelfieSkip = useCallback(async (next: Continuation) => {
        approvedAttrsRef.current?.delete(PRESENCE_KEY);
        selfieRef.current = null;
        await next();
    }, []);

    /** Attribute step-up entry: gate the DELTA through the consent screen,
     *  then sign the bound approval. Never a re-listing of the whole grant —
     *  the holder decides on what CHANGED. */
    const startStepUp = async (payload: QRPayload) => {
        const currentProfile = useProfileStore.getState().profile;
        const added = payload.addedAttributes ?? [];
        // The consent plan is built from a view of the payload narrowed to
        // the delta; requirements/vouchers stay so gov keys keep their badge
        // and their disclosure path.
        const deltaView: QRPayload = { ...payload, requestedAttributes: added };
        const plan = buildConsentPlan(deltaView, currentProfile);
        if (plan.length === 0) {
            // Nothing the wallet can put on the screen means nothing it can
            // honestly approve — an empty consent plan must never stand in
            // for consent (the wallet-v1.3.68 rule). The browser falls back
            // to its ceremony when this approval never completes.
            fail(t('connect.nothingToApprove'));
            return;
        }
        // No enclave on this path: the ceremony host is the IdP.
        await gateThen(deltaView, null, () => doStepUpApprove(payload));
    };

    /** Sign the request-bound approval and post it with the attribute values
     *  for the FULL requested set (the IdP stores none between sessions). */
    const doStepUpApprove = async (payload: QRPayload) => {
        setStep('authenticating');
        try {
            const options = payload.approvalOptions;
            if (!payload.approval || !options?.publicKey) {
                throw new Error(t('connect.malformedApproval'));
            }
            const credential = resolveStepUpCredential(options);
            if (!credential) {
                throw new Error(t('connect.credentialNotHeld'));
            }
            // One fresh biometric for the whole approval — same shape as the
            // vault-approval screen: on iOS the signature itself is Face
            // ID-gated, so authenticate the signing context here; on Android
            // the strong-biometric prompt authorises the signing key.
            const approvedBio = await freshBiometric(t('connect.approveMoreData'), t('common.cancel'));
            if (!approvedBio) {
                router.replace('/(tabs)');
                return;
            }
            const currentProfile = useProfileStore.getState().profile;
            // Values for the full requested set, gated by the merged approved
            // set (prior grant + this delta decision).
            const attributes = await resolveRequestedAttributes(
                payload,
                currentProfile,
                approvedAttrsRef.current,
                null,
            );
            await completeAttributeApproval(payload.approval, options, credential, attributes ?? {});
            warmWalletAttestation();
            recordCeremonyTrace(payload, {
                channel: 'push',
                sharedValues: attributes,
                approved: approvedAttrsRef.current,
            });
            if (gracePeriodSec > 0) setUnlocked(gracePeriodSec * 1000);
            setStep('done');
        } catch (e: any) {
            console.error('[CONNECT] step-up approval FAILED:', e?.message, e);
            fail(`Approval failed: ${e?.message ?? e}`);
        }
    };

    const handleApprove = useCallback(async (spend: { on: boolean; cap: number }) => {
        // Never die silently: an async onPress that rejects (or an early
        // return) is invisible in RN — the tap just "does nothing". Log the
        // entry and route ANY failure to the error screen.
        const attestation = attested.result;
        if (!qr || !attestation) {
            console.warn(
                `[CONNECT] approve pressed without state (qr=${!!qr}, attestation=${!!attestation}) — ignoring`
            );
            return;
        }
        console.log(`[CONNECT] approve pressed (mode=${qr.mode ?? 'standard'}, changed=${attestationChanged})`);
        spendChoice.current = { request: qr, ...spend };
        try {
            // The approval screen decided the request in full, so the gate
            // lets the ceremony run without a second screen. It carried the
            // checklist, so Approve commits the disclosure decision as well as
            // the trust decision, recorded as persistent, which the screen
            // states in as many words. With no checklist nothing is shared.
            // The passkey still asks for Face ID when it signs. Taken by the
            // very next gate, the one just below (see decisionSlot).
            decided.set(
                attributesGated && consentItems.length > 0
                    ? commitSignInConsent(qr, attestation, consentItems, consentSelected, true)
                    : new Set(),
            );

            // Voucher-only: extend the live session to this enclave (one biometric,
            // no sign-in). Handled separately — no WebAuthn registration/relay.
            if (qr.mode === 'voucher-only') {
                await gateThen(qr, attestation, () => doVoucherOnly(qr, attestation));
                return;
            }

            await gateThen(qr, attestation, async () => {
                const ceremony = async () => {
                    // If attestation changed AND the RP *is* the enclave app
                    // (enclave-as-RP: the credential lives in the enclave's sealed
                    // KV), the new KV means our old credential no longer exists
                    // server-side — remove it and re-register.
                    //
                    // Never do this for IdP-brokered ceremonies (rpId = the IdP,
                    // e.g. privasys.id, with a separate appHost): the credential
                    // lives at the IdP and survives app redeploys, and re-register
                    // would mint a NEW pairwise userHandle — a brand-new identity
                    // that silently orphans everything keyed to the old sub
                    // (tenants, vault keys, billing). A changed app enclave only
                    // needs the user's approval, then a normal authenticate.
                    const rpIsEnclave = !qr.appHost || qr.appHost === qr.rpId;
                    const credential = credentialFor(qr);
                    if (!credential && notifiedIdentity(qr.sessionId)) {
                        fail(t('connect.credentialNotHeld'));
                        return;
                    }
                    if (credential && attestationChanged && rpIsEnclave) {
                        // Two-phase swap: the old credential (and its hardware key)
                        // is removed only AFTER the replacement registration fully
                        // succeeds — a failed re-register must never leave the user
                        // with no credential and a destroyed key.
                        console.log('[CONNECT] attestation changed — re-registering, old credential retired on success');
                        await doRegister(qr, attested, { credentialId: credential.credentialId, keyAlias: credential.keyAlias });
                    } else if (credential) {
                        await doAuthenticate(qr, attested, credential.keyAlias, credential.credentialId, credential.serverRpId);
                    } else {
                        await doRegister(qr, attested);
                    }
                    // Approving this enclave also approves the attested cross-enclave
                    // dependencies it declares (OID 7.1), cached by (app-id, identity)
                    // with this app as provenance and reused wherever they recur.
                    try {
                        recordDeclaredDependencies(attestation.custom_oids, 'approved', qr.rpId);
                    } catch (depErr) {
                        console.warn('[CONNECT] recording dependency approvals failed (non-fatal):', depErr);
                    }
                };
                // What the app asked for and the holder does not have yet is
                // acquired FIRST (details, an ID check), and the sign-in runs
                // after: see AcquisitionResume.
                const missing = getMissingAttributes(qr, useProfileStore.getState().profile);
                if (missing.length > 0) {
                    console.log(`[CONNECT] missing attributes: ${missing.join(', ')}: acquiring before the sign-in`);
                    dispatch(flow.acquireThenSignIn(missing, ceremony));
                    return;
                }
                await ceremony();
            });
        } catch (e: any) {
            console.error('[CONNECT] approve FAILED:', e?.message, e);
            fail(`Approval failed: ${e?.message ?? e}`);
        }
        // consentItems/consentSelected are load-bearing deps, not decoration.
        // The checklist is seeded by an effect AFTER the step becomes
        // 'attestation', which is later than qr/attestation last changed, so
        // without them this callback closed over the EMPTY initial array and
        // the commit was skipped (observed on 1.3.83). Today that would share
        // nothing the holder ticked.
    }, [
        qr,
        attested,
        attestationChanged,
        gateThen,
        attributesGated,
        consentItems,
        consentSelected,
    ]);

    /** Build the wallet-side session-relay argument from the QR payload
     *  and the verified attestation, or return undefined when the QR did
     *  not opt in. Shared by doRegister and doAuthenticate so first-time
     *  users get the same sealed-transport binding as returning users. */
    const buildSessionRelayArg = (
        payload: QRPayload,
        att: AttestationResult | null,
    ): { sdkPub: string; appHost: string; quoteHash: string; nonce: string } | undefined => {
        if (payload.mode !== 'session-relay' || !payload.sdkPub) return undefined;
        if (!payload.appHost) {
            throw new Error('session-relay mode requires appHost');
        }
        if (!att) {
            throw new Error('session-relay mode requires verified attestation');
        }
        return {
            sdkPub: payload.sdkPub,
            appHost: payload.appHost,
            quoteHash: deriveQuoteHash(att),
            // The QR-supplied nonce is the canonical replay window for
            // this session. Fall back to the broker session id when
            // the QR is still on v1 (no `nonce` field).
            nonce: payload.nonce ?? payload.sessionId,
        };
    };

    /** Voucher-only approval: extend a LIVE browser session to an additional
     *  enclave (`qr.appHost`) with a SINGLE biometric — no sign-in ceremony,
     *  no relay. Reuses the credential the user already has for `qr.rpId`:
     *   1. FIDO2 authenticate against that credential → a fresh wallet session
     *      token + the pairwise sub (one biometric; its grace window covers the
     *      voucher signature that follows);
     *   2. bootstrap `appHost` with the browser-supplied throwaway sdkPub to
     *      read the enclave's enc_pub;
     *   3. sign + upload the EncAuth voucher for `appHost`, if privasys.id
     *      answers with the very session the request names: the holder's own,
     *      which the browser polls.
     *  The browser's poll then sees the new voucher and resumes the sealed
     *  session silently. */
    const doVoucherOnly = async (payload: QRPayload, att: AttestationResult | null) => {
        // Every early guard must also switch to the error step — setError alone
        // leaves the approval screen up and the tap looks dead.
        if (!att) {
            fail(t('connect.noVerifiedAttestation'));
            return;
        }
        if (!payload.appHost || !payload.clientId || !payload.sdkPub || !payload.sid) {
            fail(t('connect.malformedApprovalRequest'));
            return;
        }
        const credential = credentialFor(payload);
        if (!credential) {
            fail(`No credential for ${payload.rpId}. Sign in first, then add the tool.`);
            return;
        }
        setStep('authenticating');
        try {
            // 1. Authenticate against the existing credential to mint a fresh
            //    wallet session token. No relay. The voucher's subject comes
            //    from the IdP when the voucher's sid is allocated.
            const auth = await fido2.authenticate(
                payload.rpId,
                credential.keyAlias,
                credential.credentialId,
                payload.sid, // correlation only; no browser relay on this path
                credential.serverRpId,
            );
            if (!auth.sessionToken) {
                throw new Error('authentication did not return a session');
            }
            // The spending the card carried, before the voucher: the page's
            // resume then finds both. For the app attested here, the voucher's
            // own, never one the push names.
            await grantVoucherSpend(payload, credential.keyAlias, auth.sessionToken, att);
            // 2. Bootstrap the enclave to read its enc_pub (throwaway sdkPub).
            const bs = await fido2.bootstrapHost(payload.appHost, payload.sdkPub);
            // 3. Sign + upload the voucher for this host.
            await issueEncAuthForSignIn({
                walletSessionToken: auth.sessionToken,
                keyId: credential.keyAlias,
                clientId: payload.clientId,
                encPubB64: bs.encPub,
                quoteHashHex: deriveQuoteHash(att),
                attestation: att,
                host: payload.appHost,
                onlySid: payload.sid,
            });
            // Surface the newly-trusted enclave on the Home tab.
            addTrustedApp({
                rpId: payload.appHost,
                origin: payload.appHost,
                appName: storeNameRef.current ?? payload.appHost,
                mrenclave: att.mrenclave,
                mrtd: att.mrtd,
                rtmr1: att.rtmr1,
                rtmr2: att.rtmr2,
                codeHash: att.workload_code_hash,
                configRoot: att.workload_config_merkle_root,
                teeType: att.tee_type || 'sgx',
                gpu: hasGpu(att),
                lastVerified: Math.floor(Date.now() / 1000),
                credentialId: '', // voucher-only trust row (no passkey on this host)
            });
            // Audit trail: the user was asked to authenticate to extend the
            // sealed session to this enclave — a ceremony in its own right.
            recordCeremonyTrace(payload, {
                channel: params.source === 'push' ? 'push' : 'qr',
                attestation: att,
            });
            setStep('done');
            console.log(`[CONNECT] voucher-only: issued voucher for ${payload.appHost}`);
        } catch (e: any) {
            console.error('[CONNECT] voucher-only failed:', e?.message ?? e);
            fail(
                e instanceof NotThisSession
                    ? t('connect.sessionNotYours')
                    : `Could not add ${payload.appHost}: ${e?.message ?? e}`,
            );
        }
    };

    /** EncAuth voucher issuance after a successful session-relay sign-in
     *  (Phase C wiring). The voucher is what the browser establishes the
     *  app's sealed session from (the only bootstrap the enclave asserts the
     *  holder's identity on) and what lets it re-bootstrap silently later
     *  (idle TTL, reload) without waking this wallet. Resolves once the
     *  upload is done or has failed: failures are logged, never thrown, so
     *  they can delay but not break the sign-in (the browser then waits out
     *  its voucher window and falls back to an anonymous session). */
    const maybeIssueEncAuth = (
        payload: QRPayload,
        att: AttestationResult | null,
        keyAlias: string,
        result: { sessionToken: string; userId?: string; subject?: string; sessionRelay?: fido2.SessionRelayBinding },
        relayArg: { quoteHash: string } | undefined,
    ): Promise<void> => {
        if (!result.sessionRelay || !relayArg) return Promise.resolve();
        if (!payload.clientId) {
            console.log('[CONNECT] payload has no clientId — skipping EncAuth voucher (silent rebind disabled)');
            return Promise.resolve();
        }
        if (!result.userId || !result.sessionToken) {
            console.log('[CONNECT] missing userId/sessionToken — skipping EncAuth voucher');
            return Promise.resolve();
        }
        if (!att) return Promise.resolve();
        const upload = issueEncAuthForSignIn({
            walletSessionToken: result.sessionToken,
            keyId: keyAlias,
            clientId: payload.clientId,
            encPubB64: result.sessionRelay.encPub,
            quoteHashHex: relayArg.quoteHash,
            attestation: att,
            host: payload.appHost,
        }).then(
            ({ sid }) => console.log(`[CONNECT] EncAuth voucher uploaded (sid=${sid.substring(0, 8)}…)`),
            (err) => console.warn('[CONNECT] EncAuth voucher upload failed (silent rebind disabled):', err),
        );
        // No spend consent here. This runs BEFORE the relay, and a consent
        // recorded for a sign-in whose relay then fails is one the holder
        // cannot withdraw from the wallet: an unrelayed credential is never
        // saved, so there is no Service Details entry for it. See
        // spendGrantFor, called once the relay has succeeded.
        return upload;
    };

    /**
     * The spend consent the approval screen carried, as a function to call
     * once the sign-in has reached the browser.
     *
     * Built when the ceremony runs, with the choice the holder's tap on
     * Approve took (spendChoice). The card's own state only draws the card.
     *
     * Same conditions the grant has always had (a sealed session-relay
     * sign-in with a client id and a subject): only where it is recorded
     * moved.
     */
    const spendGrantFor = (
        payload: QRPayload,
        att: AttestationResult | null,
        keyAlias: string,
        result: { sessionToken: string; userId?: string; sessionRelay?: fido2.SessionRelayBinding },
        relayArg: { quoteHash: string } | undefined,
    ): (() => void) => {
        const cap = allowedSpend(payload);
        return () => {
            if (cap === null) return;
            if (!result.sessionRelay || !relayArg || !payload.clientId || !result.userId || !result.sessionToken) {
                return;
            }
            if (att) grantSpend(payload, cap, keyAlias, result.sessionToken, att);
        };
    };

    /** Record the spend consent the approval screen carried, once the sign-in
     *  succeeded. Keyed by the app's ATTESTED id (OID 3.6 from the verified
     *  certificate), so a payload cannot name another app as the spender. A
     *  declined ask records nothing; an existing consent is left alone (the
     *  holder manages caps and withdrawal from Service Details or
     *  privasys.id/account). Failures are logged, never block the sign-in:
     *  the app then simply cannot spend until the holder allows it. */
    const grantSpend = (payload: QRPayload, cap: number, keyAlias: string, walletSessionToken: string, att: AttestationResult) => {
        const appId = appIdFromOids(att.custom_oids);
        if (!appId) {
            console.warn('[CONNECT] spend consent skipped: the attested certificate carries no app id');
            return;
        }
        // The holder binds the consent to a ledger handle of the wallet's own
        // making, signed with this identity's passkey (the one that just signed
        // the sign-in): the platform debits by that handle and nothing names
        // the holder (services/spend-binding.ts). No signature, no consent:
        // the app then cannot spend until the holder allows it again.
        void bindSpendConsent(keyAlias, appId, cap)
            .then((binding) =>
                grantSpendConsent(walletSessionToken, appId, cap, {
                    appHost: payload.appHost,
                    appName: payload.appName,
                }, binding),
            )
            .then(
                (c) => console.log(`[CONNECT] spend consent recorded for ${appId.substring(0, 8)}… (cap ${c.cap})`),
                (err) => console.warn('[CONNECT] spend consent failed (the app cannot spend until allowed):', err),
            );
    };

    /** The spend consent of a voucher-only card, with the cap the holder set
     *  on it. Logged, never thrown: the app is still approved, and cannot
     *  spend until the holder allows it. */
    const grantVoucherSpend = async (
        payload: QRPayload,
        keyAlias: string,
        walletSessionToken: string,
        att: AttestationResult,
    ): Promise<void> => {
        const cap = allowedSpend(payload);
        if (cap === null) return;
        const appId = appIdFromOids(att.custom_oids);
        if (!appId) {
            console.warn('[CONNECT] spend consent skipped: the attested certificate carries no app id');
            return;
        }
        try {
            const binding = await bindSpendConsent(keyAlias, appId, cap);
            const c = await grantSpendConsent(walletSessionToken, appId, cap, {
                appHost: payload.appHost,
                appName: storeNameRef.current ?? undefined,
            }, binding);
            console.log(`[CONNECT] spend consent recorded for ${appId.substring(0, 8)}… (cap ${c.cap})`);
        } catch (err) {
            console.warn('[CONNECT] spend consent failed (the app cannot spend until allowed):', err);
        }
    };

    /** Full attestation (inspect + attestation-server verify) of an additional
     *  enclave host. Always verifies through as.privasys.org — extra hosts are
     *  attested once per ceremony, so we never trust a cache for them. Throws on
     *  an invalid/unreachable enclave so the caller can skip just that host. */
    const attestExtraHost = async (host: string): Promise<AttestationResult> => {
        const inspected = await inspectAttestation(host);
        const asToken = await getAttestationServerToken();
        // Background flow: verify in the user's default mode (deterministic
        // unless they opted into challenge) and always through the attestation
        // service. No UI here — a non-verified outcome throws so the caller
        // skips just this host.
        const outcome = await attestEnclave(host, {
            tee: inspected.tee_type ?? 'sgx',
            mode: verificationMode,
            attestationServerToken: asToken,
        });
        if (outcome.status !== 'verified' || !outcome.result) {
            throw new Error(`attestation ${outcome.status} for ${host}: ${outcome.message ?? ''}`);
        }
        // Merge: inspect carries the rich OID-derived fields the voucher hashes,
        // verify carries the authoritative measurements/validity.
        return { ...inspected, ...outcome.result };
    };

    /** Multi-app attestation: for every host in `extraAppHosts`, attest +
     *  bootstrap + issue an EncAuth voucher, so one ceremony seals the session
     *  to several enclaves. Runs back-to-back right after the primary voucher so
     *  the keystore's biometric grace window covers every signature in one
     *  unlock. Per-host failures are swallowed — the primary sign-in already
     *  succeeded; an unsealed extra host just falls back to a ceremony next time. */
    const issueExtraAppVouchers = async (
        payload: QRPayload,
        keyAlias: string,
        result: { sessionToken: string; userId?: string; subject?: string },
    ): Promise<SealedExtraApp[]> => {
        const sealed: SealedExtraApp[] = [];
        const hosts = (payload.extraAppHosts ?? []).filter((h) => h && h !== payload.appHost);
        if (
            hosts.length === 0 ||
            payload.mode !== 'session-relay' ||
            !payload.sdkPub ||
            !payload.clientId ||
            !result.userId ||
            !result.sessionToken
        ) {
            return sealed;
        }
        for (const host of hosts) {
            try {
                const att = await attestExtraHost(host);
                const bs = await fido2.bootstrapHost(host, payload.sdkPub);
                await issueEncAuthForSignIn({
                    walletSessionToken: result.sessionToken,
                    keyId: keyAlias,
                    clientId: payload.clientId,
                    encPubB64: bs.encPub,
                    quoteHashHex: deriveQuoteHash(att),
                    attestation: att,
                    host,
                });
                // Saved as trusted only after the relay (recordExtraApps): on
                // the path through attribute acquisition this runs before the
                // holder has finished, and an abandoned sign-in must leave
                // nothing behind on the phone.
                sealed.push({ host, att });
                console.log(`[CONNECT] extra-app voucher issued for ${host}`);
            } catch (err: any) {
                console.warn(`[CONNECT] extra-app voucher for ${host} failed:`, err?.message ?? err);
            }
        }
        return sealed;
    };

    /**
     * Register a fresh credential for the payload's RP. The hardware key gets a
     * UNIQUE per-credential alias — never the shared `fido2-<rpId>` name — so a
     * re-registration can never overwrite (and irreversibly destroy) the
     * private key of an existing credential. When `replace` is given, the
     * superseded credential and its key are retired only AFTER the new
     * registration fully succeeds and is persisted (two-phase swap).
     */
    const doRegister = async (
        payload: QRPayload,
        attested: Attested,
        replace?: { credentialId: string; keyAlias: string },
    ) => {
        setStep('authenticating');
        console.log(`[CONNECT] doRegister — origin=${payload.origin}, rpId=${payload.rpId}`);
        try {
            const keyAlias = `fido2-${payload.rpId}-${bytesToHex(Crypto.getRandomBytes(4))}`;
            const currentProfile = useProfileStore.getState().profile;
            // Build session-relay binding (mirror of doAuthenticate). Without
            // this, first-time users get a vanilla passkey and no sealed
            // session, so the chat UI cannot reach the enclave and the
            // Home tab never shows a SESSIONS row.
            const att = attested.result;
            const sessionRelayArg = buildSessionRelayArg(payload, att);
            // At privasys.id the identity's handle comes from the seed (or the
            // restored list of older identities), so a recovered phone signs
            // back in as the same identity instead of minting a new one.
            const idpBrokered = payload.origin === IDP_HOST;
            const handle = idpBrokered ? await handleForNewCredential(payload.rpId) : null;
            // Verifier credentials the sign-in asks for (privasys.id's statement
            // only): prepared, with the sign-in's own Face ID, before the passkey.
            const presentation = payload.presentationRequest
                ? await preparePresentation(payload.presentationRequest, chosenForPresentation(payload.presentationRequest), t('connect.signInRequest'), t('common.cancel'))
                : null;
            const registerOnce = () =>
                fido2.register(
                    payload.origin,
                    keyAlias,
                    payload.sessionId,
                    profileName(currentProfile),
                    handle ?? undefined,
                    sessionRelayArg,
                    { clientPhrase: idpBrokered, deviceBinding: payload.deviceCard?.binding, f5: !!presentation },
                );
            let result: Awaited<ReturnType<typeof registerOnce>>;
            try {
                result = await registerOnce();
            } catch (e) {
                if (!handle || !isRecoveryRequired(e)) throw e;
                // The identity exists and this phone has no passkey for it:
                // another phone of the holder has one, or had one. Prove the
                // identity is ours with its own recovery key and add this
                // phone beside it. A lost phone was already shut out when the
                // holder recovered or revoked it (services/device-flows.ts).
                console.log('[CONNECT] identity exists — adding this phone by its key');
                await enrolIdentity(handle, payload.rpId);
                result = await registerOnce();
            }
            // privasys.id waits for the presentation or "none" on this session.
            if (presentation && result.sessionToken) {
                await sendPresentation(presentation, result.sessionToken, payload.sessionId, approvedAttrsRef.current);
            }
            if (idpBrokered && result.sessionToken) {
                const id = result.userId || handle;
                if (id) void protectIdentity(result.sessionToken, id, payload.rpId).then(syncIdentityIndex);
            }

            // Check for missing attributes before relaying
            const credential: NewCredential = {
                credentialId: result.credentialId,
                keyAlias,
                userHandle: result.userHandle,
                userName: result.userName,
                serverRpId: result.serverRpId,
            };
            const missing = getMissingAttributes(payload, currentProfile);
            if (missing.length > 0) {
                console.log(`[CONNECT] missing attributes: ${missing.join(', ')} — prompting acquisition`);
                dispatch(flow.acquireThenRelay(missing, {
                    payload,
                    ceremony: result,
                    trust: { kind: 'persist', credential, replace },
                    attestation: att,
                    // Signed now, inside this Face ID's grace (see the type).
                    voucher: maybeIssueEncAuth(payload, att, keyAlias, result, sessionRelayArg),
                    extraApps: issueExtraAppVouchers(payload, keyAlias, result),
                    grantSpend: spendGrantFor(payload, att, keyAlias, result, sessionRelayArg),
                }));
                return;
            }

            // Relay to browser BEFORE persisting: if the relay fails the
            // credential must not appear in "Connected Services".
            await relaySignIn({
                payload,
                ceremony: result,
                attestation: att,
                voucher: () => maybeIssueEncAuth(payload, att, keyAlias, result, sessionRelayArg),
                extraApps: () => issueExtraAppVouchers(payload, keyAlias, result),
                grantSpend: spendGrantFor(payload, att, keyAlias, result, sessionRelayArg),
                trust: { kind: 'persist', credential, replace },
                graceSec: gracePeriodSec,
            });
        } catch (e: any) {
            console.error(`[CONNECT] registration FAILED:`, e.message, e);
            fail(`Registration failed: ${e.message}`);
        }
    };

    const doAuthenticate = async (
        payload: QRPayload,
        attested: Attested,
        keyAlias: string,
        credentialId: string,
        serverRpId?: string
    ) => {
        setStep('authenticating');
        console.log(`[CONNECT] doAuthenticate — origin=${payload.origin}, credentialId=${credentialId.substring(0, 16)}...`);
        try {
            // Build session-relay binding inputs only when the QR opted in.
            // The IdP recomputes SHA-256(domain || nonce || sdk_pub ||
            // quote_hash || enc_pub || session_id) and rejects on
            // mismatch, so the issued JWT proves the wallet attested
            // exactly the listed quote.
            const att = attested.result;
            const sessionRelayArg = buildSessionRelayArg(payload, att);

            // Verifier credentials the sign-in asks for (privasys.id's statement
            // only): prepared, with the sign-in's own Face ID, before the passkey.
            const presentation = payload.presentationRequest
                ? await preparePresentation(payload.presentationRequest, chosenForPresentation(payload.presentationRequest), t('connect.signInRequest'), t('common.cancel'))
                : null;
            const result = await fido2.authenticate(
                payload.origin,
                keyAlias,
                credentialId,
                payload.sessionId,
                serverRpId,
                sessionRelayArg,
                // A device sign-in: the passkey signs over what its card showed.
                payload.deviceCard?.binding,
                !!presentation,
            );
            // privasys.id waits for the presentation or "none" on this session.
            if (presentation && result.sessionToken) {
                await sendPresentation(presentation, result.sessionToken, payload.sessionId, approvedAttrsRef.current);
            }
            // An identity made before recovery keys existed gets one at its next
            // sign-in, with the session this ceremony just opened.
            if (payload.origin === IDP_HOST && result.sessionToken && result.userId) {
                void protectIdentity(result.sessionToken, result.userId, payload.rpId).then(syncIdentityIndex);
            }

            // Check for missing attributes before relaying
            const currentProfile = useProfileStore.getState().profile;
            const missing = getMissingAttributes(payload, currentProfile);
            if (missing.length > 0) {
                console.log(`[CONNECT] missing attributes: ${missing.join(', ')} — prompting acquisition`);
                dispatch(flow.acquireThenRelay(missing, {
                    payload,
                    ceremony: result,
                    trust: { kind: 'refresh', attested: attested.result, verified: attested.verified, target: attested.target },
                    attestation: att,
                    // Signed now, inside this Face ID's grace (see the type).
                    voucher: maybeIssueEncAuth(payload, att, keyAlias, result, sessionRelayArg),
                    extraApps: issueExtraAppVouchers(payload, keyAlias, result),
                    grantSpend: spendGrantFor(payload, att, keyAlias, result, sessionRelayArg),
                }));
                return;
            }

            await relaySignIn({
                payload,
                ceremony: result,
                attestation: att,
                voucher: () => maybeIssueEncAuth(payload, att, keyAlias, result, sessionRelayArg),
                extraApps: () => issueExtraAppVouchers(payload, keyAlias, result),
                grantSpend: spendGrantFor(payload, att, keyAlias, result, sessionRelayArg),
                // The row is looked up under the key attested in startFlow, and
                // records only what the attestation service verified in this
                // flow: a flow continued past an unreachable or invalid
                // verification records no measurement (see trustAfterSignIn).
                trust: {
                    kind: 'refresh',
                    attested: attested.result,
                    verified: attested.verified,
                    target: attested.target,
                },
                graceSec: gracePeriodSec,
            });
        } catch (e: any) {
            console.error(`[CONNECT] authentication FAILED:`, e.message, e);
            fail(`Authentication failed: ${e.message}`);
        }
    };

    /**
     * Relay a finished ceremony (see finishSignIn), then land on the terminal
     * screen, or on the error screen when an essential attribute did not
     * resolve. Throws when the relay itself fails; the caller names the
     * failure.
     */
    const relaySignIn = async (
        finish: Omit<SignInFinish, 'channel' | 'approved' | 'selfie' | 'pushToken' | 'storeName' | 'onRelaying'>,
    ): Promise<void> => {
        const outcome = await finishSignIn({
            ...finish,
            channel: params.source === 'push' ? 'push' : 'qr',
            approved: approvedAttrsRef.current,
            selfie: selfieRef.current,
            pushToken,
            storeName: storeNameRef.current,
            onRelaying: () => setStep('relaying'),
        });
        if (!outcome.relayed) {
            fail(t('connect.essentialNotShared', { attributes: outcome.undelivered.map((k) => attributeLabel(k)).join(', ') }));
            return;
        }
        routeTerminal(finish.payload, outcome.attributes);
    };

    const handleReject = () => {
        if (pendingId) usePendingSignInsStore.getState().forget(pendingId);
        router.replace('/(tabs)');
    };

    /**
     * Called when the user has finished providing missing attributes.
     * Re-reads the profile, then runs the sign-in, or completes the relay of
     * one that already ran, as the step's `resume` says.
     */
    const handleAttributesAcquired = useCallback(async (resume: AcquisitionResume) => {
        // The usual case: the sign-in has not run yet.
        if (resume.kind === 'ceremony') {
            if (!qr) return;
            const requiredMissing = getRequiredMissing(
                getMissingAttributes(qr, useProfileStore.getState().profile),
                qr.attributeRequirements,
            );
            if (requiredMissing.length > 0) {
                Alert.alert(
                    t('connect.missingInfoTitle'),
                    t('connect.missingInfoBody', {
                        attributes: requiredMissing.map((k) => attributeLabel(k)).join(', ')
                    }),
                );
                return;
            }
            if (Date.now() - qrReadAt.current > SIGN_IN_WINDOW_MS) {
                // What the holder added is kept; this sign-in's session at
                // privasys.id has expired, and a fresh code finishes at once.
                fail(t('connect.detailsReadyScanAgain'));
                return;
            }
            try {
                await resume.run();
            } catch (e: any) {
                console.error('[CONNECT] sign-in after acquiring attributes FAILED:', e?.message, e);
                fail(`Approval failed: ${e?.message ?? e}`);
            }
            return;
        }
        const { pending } = resume;

        // Re-check: are any *essential* attributes still missing? Optional ones
        // (per the IdP's attributeRequirements, or the email+name fallback) never block.
        const requiredMissing = getRequiredMissing(
            getMissingAttributes(pending.payload, useProfileStore.getState().profile),
            pending.payload.attributeRequirements,
        );
        if (requiredMissing.length > 0) {
            Alert.alert(
                t('connect.missingInfoTitle'),
                t('connect.missingInfoBody', {
                    attributes: requiredMissing.map((k) => attributeLabel(k)).join(', ')
                }),
            );
            return;
        }

        try {
            // Same finish as the direct paths. The voucher was signed when the
            // holder approved, so it is normally already settled and asks for
            // no second Face ID; the sealed binding rides the relay, so a
            // first-time holder who had to add attributes still gets a sealed
            // channel.
            await relaySignIn({
                payload: pending.payload,
                ceremony: pending.ceremony,
                attestation: pending.attestation,
                voucher: () => pending.voucher,
                extraApps: () => pending.extraApps,
                grantSpend: pending.grantSpend,
                trust: pending.trust,
                // Read at call time: this callback is memoised on the push
                // token, so a closure copy could be stale.
                graceSec: useSettingsStore.getState().gracePeriodSec,
            });
        } catch (e: any) {
            console.error(`[CONNECT] relay after acquisition FAILED:`, e.message, e);
            fail(`Failed to complete sign-in: ${e.message}`);
        }
    }, [pushToken, qr]);

    return (
        <>
            <View style={styles.container}>
                {step === 'loading' && (
                    <View style={styles.centered}>
                        <ActivityIndicator size="large" color={p.action} />
                        <Text style={styles.statusText}>{t('scp.loading')}</Text>
                    </View>
                )}

                {flowState.step === 'refused' && (
                    <RefusedStep
                        reason={flowState.reason}
                        fromPush={isFromPush}
                        onRetry={() => requestRef.current && void open(requestRef.current)}
                        onScan={() => router.replace('/scan')}
                        onClose={handleReject}
                    />
                )}

                {step === 'verifying' && (
                    <View style={styles.centered}>
                        <ActivityIndicator size="large" color={p.action} />
                        <Text style={styles.statusText}>{t('connect.verifyingAttestation')}</Text>
                    </View>
                )}

                {step === 'explainer' && qr && (
                    <FirstConnectExplainer
                        // The IdP-supplied name, never appName(rpId): that is a
                        // DNS label, and "drive wants to connect" reads as a
                        // glitch. Undefined falls back to a generic noun.
                        appName={appNameOrHost(qr.appName, qr.appHost ?? qr.rpId)}
                        onDone={() => {
                            setSeenFirstConnect(true);
                            setStep('attestation');
                        }}
                        onSkip={() => {
                            // A skip counts as seen. Replaying four cards the
                            // user just dismissed trains them to dismiss the
                            // approval screen behind it too.
                            setSeenFirstConnect(true);
                            setStep('attestation');
                        }}
                    />
                )}

                {(step === 'attestation' || step === 'attestation-changed') && attested.result && qr && (
                    <AttestationView
                        attestation={attested.result}
                        // The app being connected to, not the FIDO2 rpId. For an
                        // IdP-brokered ceremony those differ: rpId is
                        // privasys.id for every client, and showing it as the
                        // address would name the identity provider instead of
                        // the app the user is about to let in.
                        rpId={qr.appHost ?? qr.rpId}
                        // Store name first, then whatever the IdP supplied.
                        // Never appName(rpId): that is a DNS label, and putting
                        // it where a name goes dresses up a hostname fragment
                        // as something a publisher chose.
                        displayName={listing?.name || appNameOrHost(qr.appName, qr.appHost ?? qr.rpId) || undefined}
                        listing={listing}
                        header={
                            <>
                                <RequestFacts qr={qr} />
                                <OwnPasskeysNote qr={qr} />
                            </>
                        }
                        isChanged={step === 'attestation-changed'}
                        diff={step === 'attestation-changed' ? attestStep.attestationDiff : undefined}
                        verificationLevel={attestStep.verificationLevel}
                        verification={attestStep.verification ?? undefined}
                        releases={attestStep.releases}
                        dependencies={attestStep.dependencyItems.map((d) => ({
                            name: d.provenance.name,
                            named: d.provenance.named,
                            label: d.provenance.label,
                            url: d.provenance.url,
                            status: d.status,
                            published: d.provenance.published,
                        }))}
                        attributes={attributesGated && consentItems.length > 0 ? {
                            appLabel: listing?.name || appNameOrHost(qr.appName, qr.appHost ?? qr.rpId) || appName(qr.appHost ?? qr.rpId),
                            items: consentItems.map((i) => ({
                                key: i.key,
                                label: i.label,
                                essential: i.essential,
                                preview: i.preview,
                                // No preview means the value is not a stored
                                // string: say WHY rather than leaving the row
                                // blank. Each variant is a whole sentence,
                                // because the separator and word order differ
                                // by language.
                                note: i.key === PRESENCE_KEY
                                    ? t('connect.sublabelPresence')
                                    : !i.hasValue
                                        ? t('connect.sublabelWillBeVerified')
                                        : i.gov
                                            ? t('connect.sublabelGov')
                                            : undefined,
                            })),
                            selected: consentSelected,
                            onToggle: toggleConsentAttr,
                        } : undefined}
                        spend={qr.spend ? {
                            appLabel: listing?.name || appNameOrHost(qr.appName, qr.appHost ?? qr.rpId) || appName(qr.appHost ?? qr.rpId),
                            enabled: spendOn,
                            cap: spendCap,
                            capLabel: spendCap
                                ? t('attestation.spendPerMonth', { amount: formatCap(spendCap, '') })
                                : t('attestation.spendNoCap'),
                            onToggle: () => setSpendOn((v) => !v),
                            onStep: (dir) => setSpendCap((c) => Math.max(0, c + dir * CREDITS_PER_GBP)),
                        } : undefined}
                        onApprove={() => handleApprove({ on: spendOn, cap: spendCap })}
                        onReject={handleReject}
                        onChallenge={attestStep.challenge}
                        challengeInFlight={attestStep.challengeInFlight}
                    />
                )}

                {flowState.step === 'sign-in' && qr && (
                    <SignInStep
                        qr={qr}
                        items={consentItems}
                        selected={consentSelected}
                        onToggle={toggleConsentAttr}
                        remember={consentRemember}
                        onRememberChange={setConsentRemember}
                        onDeny={handleReject}
                        onApprove={() => handleSignInApprove(flowState.next)}
                    />
                )}

                {flowState.step === 'selfie' && (
                    <PresenceSelfieStep
                        appName={qr?.appName}
                        permission={selfiePermission}
                        requestPermission={requestSelfiePermission}
                        onCaptured={(selfie) => handleSelfieCaptured(flowState.next, selfie)}
                        onSkip={() => handleSelfieSkip(flowState.next)}
                    />
                )}

                {step === 'biometric' && (
                    <View style={styles.centered}>
                        <Text style={styles.title}>{t('connect.authenticate')}</Text>
                        <Text style={styles.subtitle}>
                            {isTrusted
                                ? t('connect.signInTo', { host: qr?.rpId })
                                : t('connect.confirmWithBiometrics')}
                        </Text>
                        <ActivityIndicator size="large" color={p.action} />
                        <Pressable style={styles.cancelButton} onPress={handleReject}>
                            <Text style={styles.cancelButtonText}>{t('common.cancel')}</Text>
                        </Pressable>
                    </View>
                )}

                {step === 'authenticating' && (
                    <View style={styles.centered}>
                        <ActivityIndicator size="large" color={p.action} />
                        <Text style={styles.statusText}>
                            {getCredentialForRp(qr?.rpId || '')
                                ? t('connect.signingIn')
                                : t('connect.registeringCredential')}
                        </Text>
                        <Pressable style={styles.cancelButton} onPress={handleReject}>
                            <Text style={styles.cancelButtonText}>{t('common.cancel')}</Text>
                        </Pressable>
                    </View>
                )}

                {flowState.step === 'acquire-attributes' && qr && (
                    <AttributeAcquisitionStep
                        rpId={qr.rpId}
                        appName={appNameOrHost(qr.appName, qr.appHost ?? qr.rpId)}
                        privacyPolicyUrl={qr.privacyPolicyUrl}
                        missingAttributes={flowState.missing}
                        attributeRequirements={qr.attributeRequirements}
                        attestation={attested.result}
                        onComplete={() => handleAttributesAcquired(flowState.resume)}
                        onCancel={handleReject}
                    />
                )}

                {step === 'relaying' && (
                    <View style={styles.centered}>
                        <ActivityIndicator size="large" color={p.action} />
                        <Text style={styles.statusText}>{t('connect.sendingToBrowser')}</Text>
                    </View>
                )}

                {step === 'done' && (
                    <View style={styles.centered}>
                        <Text style={styles.checkmark}>✓</Text>
                        <Text style={styles.title}>{t('connect.connected')}</Text>
                        <Text style={styles.subtitle}>{t('connect.connectedBody')}</Text>
                        {/* Explicit exit so the screen is never a dead end, even
                            if the auto-return timer is missed. */}
                        <Pressable style={styles.secondaryButton} onPress={() => router.replace('/(tabs)')}>
                            <Text style={styles.secondaryButtonText}>{t('common.done')}</Text>
                        </Pressable>
                    </View>
                )}

                {flowState.step === 'presence-failed' && (
                    <View style={styles.centered}>
                        <Text style={styles.errorIcon}>⚠</Text>
                        <Text style={styles.title}>{t('connect.presenceFailedTitle')}</Text>
                        <Text style={styles.subtitle}>
                            {flowState.retryable
                                ? t('connect.presenceFailedRetryable')
                                : t('connect.presenceFailedFinal')}
                        </Text>
                        <Text style={styles.presenceNote}>{t('connect.presenceFailedNote')}</Text>
                        <Pressable style={styles.secondaryButton} onPress={() => router.replace('/(tabs)')}>
                            <Text style={styles.secondaryButtonText}>{t('common.done')}</Text>
                        </Pressable>
                    </View>
                )}

                {flowState.step === 'error' && (
                    <View style={styles.centered}>
                        <Text style={styles.errorIcon}>✕</Text>
                        <Text style={styles.title}>{t('connect.connectionFailed')}</Text>
                        {flowState.message && <Text style={styles.errorText}>{flowState.message}</Text>}
                        <Pressable style={styles.secondaryButton} onPress={handleReject}>
                            <Text style={styles.secondaryButtonText}>{t('common.goBack')}</Text>
                        </Pressable>
                        <Pressable
                            style={styles.reportLink}
                            onPress={() => setReportOpen(true)}
                            hitSlop={8}
                        >
                            <Text style={styles.reportLinkText}>{t('connect.reportError')}</Text>
                        </Pressable>
                    </View>
                )}

                <ReportErrorModal
                    visible={reportOpen}
                    errorMessage={flowState.step === 'error' ? flowState.message : null}
                    onClose={() => setReportOpen(false)}
                />
            </View>
        </>
    );
}

// ── Report Error preview modal ──────────────────────────────────────────

/**
 * Shows the holder exactly what will be sent and to whom, then sends it.
 *
 * Nothing leaves the device until the Send button is pressed, and the text
 * above that button is the text that goes: the preview is the report, not a
 * summary of it. The copy button stays, because every way sending can fail
 * (no mailer configured, too many reports recently, no network) leaves a
 * report the holder can still paste into an email themselves.
 */
function ReportErrorModal({
    visible,
    errorMessage,
    onClose,
}: {
    visible: boolean;
    errorMessage: string | null;
    onClose: () => void;
}) {
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const { t } = useTranslation();
    const reportStyles = useMemo(() => makeReportStyles(p), [p]);
    const report = visible ? buildErrorReport(errorMessage) : '';
    const [contact, setContact] = useState('');
    const [sending, setSending] = useState(false);

    const onCopy = async () => {
        await Clipboard.setStringAsync(report);
        Alert.alert(
            t('common.copied'),
            t('connect.reportCopied', { destination: REPORT_INBOX }),
            [{ text: t('common.ok'), onPress: onClose }],
        );
    };

    const onSend = async () => {
        setSending(true);
        try {
            await sendErrorReport({ message: report, contact, context: 'connect' });
            Alert.alert(
                t('connect.reportSentTitle'),
                t('connect.reportSentBody', { destination: REPORT_INBOX }),
                [{ text: t('common.ok'), onPress: onClose }],
            );
        } catch (e) {
            // Every failure ends the same way: leave the modal open so the copy
            // button is still there, and say which fallback applies.
            const reason: ReportFailure = e instanceof ReportSendError ? e.reason : 'failed';
            const bodies: Record<ReportFailure, string> = {
                unavailable: t('connect.reportUnavailableBody', { destination: REPORT_INBOX }),
                rateLimited: t('connect.reportRateLimitedBody', { destination: REPORT_INBOX }),
                network: t('connect.reportNetworkBody', { destination: REPORT_INBOX }),
                failed: t('connect.reportFailedBody', { destination: REPORT_INBOX }),
            };
            Alert.alert(t('connect.reportFailedTitle'), bodies[reason], [{ text: t('common.ok') }]);
        } finally {
            setSending(false);
        }
    };

    return (
        <Modal visible={visible} animationType="slide" onRequestClose={onClose} transparent={false}>
            <RNView style={[reportStyles.screen, { paddingTop: insets.top + 12 }]}>
                <RNView style={reportStyles.header}>
                    <Pressable onPress={onClose} hitSlop={10}>
                        <Ionicons name="close" size={24} color={p.textPrimary} />
                    </Pressable>
                    <Text style={reportStyles.headerTitle}>{t('connect.reportError')}</Text>
                    <RNView style={{ width: 24 }} />
                </RNView>

                <RNView style={reportStyles.destinationCard}>
                    <Text style={reportStyles.destinationLabel}>{t('connect.reportDestination')}</Text>
                    <Text style={reportStyles.destinationValue}>{REPORT_INBOX}</Text>
                    <Text style={reportStyles.destinationNote}>{t('connect.reportNote')}</Text>
                </RNView>

                <RNView style={reportStyles.contactRow}>
                    <Text style={reportStyles.previewLabel}>{t('connect.reportContactLabel')}</Text>
                    <TextInput
                        style={reportStyles.contactInput}
                        value={contact}
                        onChangeText={setContact}
                        placeholder={t('connect.reportContactPlaceholder')}
                        placeholderTextColor={p.textSecondary}
                        autoCapitalize="none"
                        autoCorrect={false}
                        keyboardType="email-address"
                        editable={!sending}
                    />
                </RNView>

                <Text style={reportStyles.previewLabel}>{t('connect.reportContents')}</Text>
                <ScrollView style={reportStyles.previewScroll} contentContainerStyle={{ padding: 12 }}>
                    <Text style={reportStyles.previewText} selectable>
                        {report}
                    </Text>
                </ScrollView>

                <RNView style={[reportStyles.actions, { paddingBottom: insets.bottom + 16 }]}>
                    <Pressable style={reportStyles.cancelButton} onPress={onCopy} disabled={sending}>
                        <Ionicons name="copy-outline" size={16} color={p.textPrimary} />
                        <Text style={reportStyles.cancelButtonText}>{t('connect.copyReport')}</Text>
                    </Pressable>
                    <Pressable
                        style={[reportStyles.copyButton, sending && reportStyles.buttonBusy]}
                        onPress={onSend}
                        disabled={sending}
                    >
                        {sending ? (
                            <ActivityIndicator size="small" color="#FFFFFF" />
                        ) : (
                            <Ionicons name="send-outline" size={16} color="#FFFFFF" />
                        )}
                        <Text style={reportStyles.copyButtonText}>
                            {sending ? t('connect.reportSending') : t('connect.sendReport')}
                        </Text>
                    </Pressable>
                </RNView>
            </RNView>
        </Modal>
    );
}

const makeReportStyles = (p: Palette) => StyleSheet.create({
    screen: { flex: 1, backgroundColor: p.screenBg },
    header: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        paddingHorizontal: 20,
        paddingBottom: 16,
    },
    headerTitle: { fontSize: 18, fontWeight: '700', color: p.textPrimary },
    destinationCard: {
        backgroundColor: p.card,
        marginHorizontal: 20,
        borderRadius: 12,
        padding: 16,
        marginBottom: 16,
    },
    destinationLabel: { fontSize: 12, color: p.textSecondary, marginBottom: 4 },
    destinationValue: { fontSize: 16, fontWeight: '600', color: p.textPrimary, marginBottom: 8 },
    destinationNote: { fontSize: 12, color: p.textSecondary, lineHeight: 18 },
    previewLabel: {
        fontSize: 13,
        fontWeight: '600',
        color: p.textSecondary,
        paddingHorizontal: 20,
        marginBottom: 6,
    },
    previewScroll: {
        flex: 1,
        marginHorizontal: 20,
        backgroundColor: p.card,
        borderRadius: 12,
        borderWidth: 1,
        borderColor: p.border,
    },
    previewText: { fontSize: 11, fontFamily: MONO, color: p.textPrimary, lineHeight: 16 },
    actions: {
        flexDirection: 'row',
        gap: 12,
        paddingHorizontal: 20,
        paddingTop: 16,
    },
    cancelButton: {
        flex: 1,
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 8,
        paddingVertical: 14,
        borderRadius: 12,
        backgroundColor: p.card,
        borderWidth: 1,
        borderColor: p.border,
    },
    cancelButtonText: { fontSize: 15, fontWeight: '600', color: p.textPrimary },
    contactRow: { paddingHorizontal: 20, marginBottom: 12 },
    contactInput: {
        backgroundColor: p.card,
        borderWidth: 1,
        borderColor: p.border,
        borderRadius: 12,
        paddingHorizontal: 14,
        paddingVertical: 12,
        fontSize: 15,
        color: p.textPrimary,
    },
    buttonBusy: { opacity: 0.7 },
    copyButton: {
        flex: 1,
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 8,
        paddingVertical: 14,
        borderRadius: 12,
        backgroundColor: p.action,
    },
    copyButtonText: { fontSize: 15, fontWeight: '600', color: '#FFFFFF' },
});


const makeStyles = (p: Palette) => StyleSheet.create({
    // The wallet's standard screen background. The fixed bottom action bars on
    // this route use the same colour — hosting them on the themed (white)
    // default made each bar read as an off-white patch around the buttons.
    container: { flex: 1, backgroundColor: p.screenBg },
    centered: {
        flex: 1,
        alignItems: 'center',
        justifyContent: 'center',
        paddingHorizontal: 40
    },
    title: { fontSize: 24, fontWeight: 'bold', textAlign: 'center', marginBottom: 8 },
    subtitle: { fontSize: 16, textAlign: 'center', opacity: 0.7, marginBottom: 20 },
    presenceNote: { fontSize: 13, textAlign: 'center', opacity: 0.55, marginBottom: 24, paddingHorizontal: 8 },
    statusText: { fontSize: 16, marginTop: 16, opacity: 0.7, textAlign: 'center' },
    checkmark: { fontSize: 64, color: p.approve, marginBottom: 16 },
    errorIcon: { fontSize: 64, color: p.danger, marginBottom: 16 },
    errorText: {
        fontSize: 14,
        color: p.danger,
        textAlign: 'center',
        marginBottom: 20,
        paddingHorizontal: 20
    },
    attestationContainer: { padding: 20, paddingTop: 80 },
    attestationAppName: {
        fontSize: 22,
        fontWeight: '700',
        textAlign: 'center',
        marginBottom: 4
    },
    attestationOrigin: {
        fontSize: 12,
        color: p.textMuted,
        textAlign: 'center',
        fontFamily: 'Inter',
        marginBottom: 20
    },
    detailsToggle: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        paddingVertical: 14,
        marginBottom: 8,
        borderRadius: 10,
        backgroundColor: p.buttonNeutral,
        gap: 8
    },
    detailsToggleText: {
        fontSize: 14,
        fontWeight: '500',
        color: p.textSecondary
    },
    detailsToggleIcon: {
        fontSize: 10,
        color: p.textMuted
    },
    bottomActions: {
        position: 'absolute',
        bottom: 0,
        left: 0,
        right: 0,
        paddingHorizontal: 20,
        paddingTop: 16,
        backgroundColor: p.screenBg,
        borderTopWidth: StyleSheet.hairlineWidth,
        borderTopColor: p.border
    },
    warningBanner: {
        backgroundColor: p.warnBg,
        borderRadius: 8,
        padding: 12,
        marginBottom: 16
    },
    warningText: { color: p.warnText, fontSize: 14, textAlign: 'center' },
    statusBanner: {
        flexDirection: 'row',
        alignItems: 'center',
        borderRadius: 12,
        padding: 16,
        marginBottom: 24,
        gap: 12
    },
    statusBannerValid: { backgroundColor: p.successBg },
    statusBannerInvalid: { backgroundColor: p.dangerBg },
    statusIcon: { fontSize: 28, fontWeight: '700' },
    statusInfo: { flex: 1, backgroundColor: 'transparent' },
    statusTitle: { fontSize: 16, fontWeight: '700' },
    statusTitleValid: { color: p.successText },
    statusTitleInvalid: { color: p.dangerText },
    statusDetail: { fontSize: 13, color: p.textSecondary, marginTop: 2 },
    teeBadge: {
        paddingHorizontal: 10,
        paddingVertical: 4,
        borderRadius: 6
    },
    teeBadgeText: { color: '#fff', fontSize: 12, fontWeight: '700', letterSpacing: 0.5 },
    verifyBadge: {
        flexDirection: 'row',
        alignItems: 'center',
        paddingHorizontal: 12,
        paddingVertical: 8,
        borderRadius: 8,
        marginBottom: 12,
        gap: 8,
    },
    verifyBadgeFresh: { backgroundColor: p.successBg, borderWidth: 1, borderColor: p.successBorder },
    verifyBadgeCached: { backgroundColor: p.cardAlt, borderWidth: 1, borderColor: p.border },
    verifyBadgeIcon: { fontSize: 14, fontWeight: '700', color: p.infoText },
    verifyBadgeText: { fontSize: 13, fontWeight: '500', color: p.textPrimary, flex: 1 },
    sectionHeader: {
        fontSize: 13,
        fontWeight: '600',
        color: p.textMuted,
        textTransform: 'uppercase',
        letterSpacing: 0.5,
        marginBottom: 8,
        marginTop: 4
    },
    attestationCard: {
        backgroundColor: p.card,
        borderRadius: 12,
        padding: 16,
        marginBottom: 16
    },
    attestationRow: {
        flexDirection: 'row',
        justifyContent: 'space-between',
        paddingVertical: 8,
        borderBottomWidth: StyleSheet.hairlineWidth,
        borderBottomColor: p.border,
        backgroundColor: 'transparent'
    },
    attestationLabel: { fontSize: 13, opacity: 0.6, flex: 1 },
    attestationValue: { fontSize: 13, fontFamily: 'Inter', flex: 2, textAlign: 'right' },
    buttonRow: { flexDirection: 'row', justifyContent: 'space-between', gap: 12 },
    approveButton: {
        flex: 1,
        backgroundColor: p.approve,
        borderRadius: 12,
        paddingVertical: 14,
        alignItems: 'center'
    },
    approveButtonText: { color: p.onGreen, fontSize: 17, fontWeight: '600' },
    rejectButton: {
        flex: 1,
        backgroundColor: p.buttonNeutral,
        borderRadius: 12,
        paddingVertical: 14,
        alignItems: 'center'
    },
    rejectButtonText: { fontSize: 17, fontWeight: '600' },
    secondaryButton: {
        backgroundColor: p.action,
        borderRadius: 12,
        paddingHorizontal: 32,
        paddingVertical: 14,
        minWidth: 160,
        alignItems: 'center'
    },
    secondaryButtonText: { color: '#fff', fontSize: 17, fontWeight: '600' },
    reportLink: {
        marginTop: 20,
        paddingVertical: 8,
        paddingHorizontal: 12,
        alignItems: 'center'
    },
    reportLinkText: { color: p.action, fontSize: 15, fontWeight: '500' },
    cancelButton: {
        marginTop: 24,
        paddingVertical: 12,
        paddingHorizontal: 24
    },
    cancelButtonText: { fontSize: 16, color: p.textMuted },
});
