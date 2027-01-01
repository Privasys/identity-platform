// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Capability approval: an attested app asking for scoped, revocable authority
 * over a resource the holder owns.
 *
 * The screen answers three questions in this order: who is asking, what of
 * yours, and for how long. Two identities appear, not one, because the app
 * asking and the service holding the data are different parties, and both must
 * be verified from attestation rather than taken from the request.
 *
 * A service may also need something from the holder before the capability can
 * exist: an approval of its own, and values to type. Both happen here, on the
 * same tap, because this is the only screen in the chain where the holder can
 * see the far end being verified, and because what they type then makes one
 * attested hop to the service that seals it.
 *
 * What the holder typed is kept on this phone (services/setup-keep.ts): a
 * service that needs a credential holds it only in its enclave's memory, so
 * the next ask for the same service sends the saved details on the holder's
 * tap instead of drawing the form again. The form comes back only when the
 * service refuses what was kept, or when the holder asks for it.
 *
 * Nothing here knows what a tenant, a folder or a mailbox is. The resource
 * service does its own domain work from a request body the wallet forwards
 * without reading, and draws its own form from a schema the wallet renders
 * without interpreting.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useFocusEffect } from '@react-navigation/native';
import { useLocalSearchParams, useRouter } from 'expo-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
    ActivityIndicator,
    Alert,
    KeyboardAvoidingView,
    Platform,
    Pressable,
    ScrollView,
    StyleSheet,
    View as RNView,
} from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { useTranslation } from 'react-i18next';

import { SetupForm } from '@/components/SetupForm';
import { SubPageHeader } from '@/components/SubPageHeader';
import { taskStyles } from '@/components/task-styles';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { useLeaveWhenShown } from '@/hooks/useLeaveWhenShown';
import { inspectAttestation, isAttestableHost } from '@/services/attestation';
import { attestationMatchesResolution, resolveApp, type ResolvedApp } from '@/services/app-resolve';
import {
    CapabilityError,
    createCapability,
    declaredConnection,
    deliverCapabilityOutcome,
    expiryFor,
    fetchPendingCapability,
    isProviderRefusal,
    isStaleTenantKey,
    revokeCapability,
    type GrantedCapability,
    type PendingCapability,
} from '@/services/capabilities';
import {
    initialAnswers,
    missingRequired,
    newEmails,
    setupPayload,
    walletEmails,
    type SetupAnswers,
    type SetupField,
    type SetupPrerequisite,
    type SetupRequirement,
} from '@/services/capability-setup';
import { runSetupOAuth, SetupOAuthError } from '@/services/setup-oauth';
import { rearmTenantKeyAt } from '@/services/drive';
import { syncGrantsIndex } from '@/services/grants-index';
import { holderFolderKeyB64 } from '@/services/holder-folder';
import { appIdFromOids } from '@/services/release-provenance';
import {
    keepSetup,
    keptSetups,
    nonSecretAnswers,
    resupplyPayload,
    type KeptSetup,
} from '@/services/setup-keep';
import { useCapabilitiesStore } from '@/stores/capabilities';
import { useCapabilityAsksStore } from '@/stores/capability-asks';
import { useConsentStore } from '@/stores/consent';
import { notify } from '@/stores/notice';
import { useProfileStore } from '@/stores/profile';
import { ATTRIBUTE_MAP, attributeLabel, primaryEmail } from '@/services/attributes';
import { recordChainOutcome, takeChainOutcome } from '@/utils/capability-chain';
import { idLabel } from '@/utils/id-label';
import { permissionLine as joinPermissions } from '@/utils/permission-line';
import { MONO } from '@/constants/fonts';

/**
 * Sent as the answers when the holder wants an account other than the one on
 * offer and has not said which yet. With no answers at all a service may grant
 * the one account it already holds; with answers that name none, it asks.
 */
const ANOTHER_ACCOUNT = { other: true };

type Phase = 'loading' | 'prerequisite' | 'ready' | 'refused' | 'working' | 'done';

/**
 * The holder's own address, but only where the app that asked has already been
 * allowed to see it. An address the holder chose to keep from this app is not
 * one the wallet volunteers on its behalf.
 */
function prefillEmailFor(appHost: string): string {
    const disclosed = useConsentStore
        .getState()
        .getRecordsForApp(appHost)
        .some((r) => r.approvedAttributes.includes('email'));
    if (!disclosed) return '';
    return primaryEmail(useProfileStore.getState().profile) ?? '';
}

/**
 * The sign-in field, when a sign-in at the provider is all a step still needs:
 * every other required field is answered and exactly one sign-in is not.
 */
function onlySignInLeft(fields: SetupField[], answers: SetupAnswers): SetupField | null {
    const gaps = missingRequired(fields, answers);
    if (gaps.length !== 1) return null;
    const field = fields.find((f) => f.name === gaps[0]);
    return field?.kind === 'oauth' && !!field.oauth ? field : null;
}

/**
 * One request, one screen. A link can deliver another request to a screen that
 * is already open (the router then changes its params in place), and everything
 * the holder typed belongs to the request it was typed for. Keyed by the
 * request, so another one starts with nothing of the last.
 */
export default function CapabilityRequestScreen() {
    const params = useLocalSearchParams<{ app_host?: string; nonce?: string; chain?: string }>();
    const appHost = String(params.app_host ?? '');
    const nonce = String(params.nonce ?? '');
    const chained = String(params.chain ?? '') === '1';
    return (
        <CapabilityRequest
            key={JSON.stringify([appHost, nonce, chained])}
            appHost={appHost}
            nonce={nonce}
            chained={chained}
        />
    );
}

function CapabilityRequest({ appHost, nonce, chained }: {
    appHost: string;
    nonce: string;
    /** This screen is a prerequisite of another approval, running under it. */
    chained: boolean;
}) {
    const { t } = useTranslation();
    const p = usePalette();
    const router = useRouter();
    const insets = useSafeAreaInsets();
    const styles = useMemo(() => ({ ...taskStyles(p), ...makeStyles(p) }), [p]);

    // An approval under way finishes for the request it was given for, even if
    // another has taken its place; only then nothing of it is shown any more.
    const shown = useRef(true);
    useEffect(() => {
        shown.current = true;
        return () => {
            shown.current = false;
        };
    }, []);
    const leave = useLeaveWhenShown(() => (router.canGoBack() ? router.back() : router.replace('/(tabs)')));

    const [phase, setPhase] = useState<Phase>('loading');
    const [refusal, setRefusal] = useState<string>('');
    const [pending, setPending] = useState<PendingCapability | null>(null);
    const [requesterAppId, setRequesterAppId] = useState<string>('');
    const [requesterName, setRequesterName] = useState<string>('');
    const [resource, setResource] = useState<ResolvedApp | null>(null);

    // What the service needs from the holder. `setup` is the step being shown;
    // `answered` is everything accepted by earlier steps, which a later one
    // must not ask for again. Both live in component state only: they hold a
    // secret, so they are never persisted and never logged.
    const [setup, setSetup] = useState<SetupRequirement | null>(null);
    const [answers, setAnswers] = useState<SetupAnswers>({});
    const [answered, setAnswered] = useState<Record<string, unknown>>({});
    const [missing, setMissing] = useState<string[]>([]);
    const [serviceMessage, setServiceMessage] = useState<string>('');
    // Every address this wallet keeps, offered as a tap under an email field,
    // and, once a connection has worked, the ones typed by hand that it does
    // not keep yet, offered for keeping.
    const profile = useProfileStore((s) => s.profile);
    const emailSuggestions = useMemo(() => walletEmails(profile), [profile]);
    const [offerEmails, setOfferEmails] = useState<string[]>([]);
    const [addedEmails, setAddedEmails] = useState<string[]>([]);
    /**
     * The service's labels for the secret fields the holder has filled in so
     * far, across every step. Labels, never values: this is what lets the
     * Access screen later say "you gave this service an app password" without
     * the wallet ever having kept one.
     */
    const [secretsSoFar, setSecretsSoFar] = useState<string[]>([]);
    /** The property names of those secrets, for what this phone keeps. */
    const [secretNamesSoFar, setSecretNamesSoFar] = useState<string[]>([]);
    /**
     * What this phone kept from an earlier approval of the same service and
     * kind, and whether it is what Approve sends. `useKept` turns false only
     * when the service's form takes its place, so the button never stands
     * there with neither.
     */
    const [kept, setKept] = useState<KeptSetup | null>(null);
    const [useKept, setUseKept] = useState(false);
    /**
     * Every account this phone kept details for at this service and kind. More
     * than one is a holder with, say, a personal and a work mailbox there: the
     * screen lets them pick which one this app gets.
     */
    const [keptChoices, setKeptChoices] = useState<KeptSetup[]>([]);
    /**
     * Connecting is one gesture. When the service's next step is only a
     * sign-in at the provider (the address it was given is a Google account,
     * say), the sign-in opens at once, as the continuation of the tap on
     * "Connect account"; and a completed sign-in sends the step, with no
     * second tap on a button that has nothing left to approve.
     */
    const [autoSignIn, setAutoSignIn] = useState<SetupField | null>(null);
    const [autoSubmit, setAutoSubmit] = useState(false);

    // Where the prerequisite chain has got to. Refs, not state, so that the
    // effect driving it can have no dependencies: it must re-run when this
    // screen is focused again and at no other time, because "focused again" is
    // exactly the event it reads as "the screen we pushed has closed".
    const chain = useRef({ queue: [] as SetupPrerequisite[], index: 0, awaiting: '', running: false });
    const leftScreen = useRef(false);

    const refuse = useCallback((reason: string) => {
        setRefusal(reason);
        setPhase('refused');
    }, []);

    useEffect(() => {
        let cancelled = false;
        (async () => {
            try {
                if (!appHost || !nonce) return refuse(t('capability.refusedMalformed'));

                // The requesting app must be an enclave. It is asking for
                // durable authority over data, which is not a claim a host we
                // cannot attest gets to make.
                if (!isAttestableHost(appHost)) return refuse(t('capability.refusedRequester'));

                // Attest FIRST, then read the request from inside that channel.
                const att = await inspectAttestation(appHost);
                const appId = appIdFromOids(att.custom_oids);
                if (!appId) return refuse(t('capability.refusedRequester'));

                const req = await fetchPendingCapability(appHost, nonce);

                // A prerequisite may not have prerequisites of its own. One
                // level is what the flow needs, and it bounds the stack: a
                // service that kept naming another approval would otherwise
                // push screens under the holder without end.
                if (chained && req.setup?.prerequisites.length) {
                    return refuse(t('capability.setup.refusedNested'));
                }

                const requester = await resolveApp(appId, appHost);

                let resolved: ResolvedApp | null;
                if (req.service_url) {
                    // The resource service IS the asking app: it names its own
                    // storage, on the host just attested (fetchPendingCapability
                    // refuses any other host). Nothing more to resolve or
                    // attest; the mint goes back to that host over RA-TLS,
                    // which attests it again.
                    resolved = {
                        app_id: appId,
                        name: requester?.name ?? '',
                        display_name: requester?.display_name ?? '',
                        hostname: appHost,
                        image_digest: requester?.image_digest ?? '',
                        is_enclave: true,
                    };
                } else {
                    // Resolve the resource service by IDENTITY, never from a URL
                    // in the request: otherwise the wallet would post a
                    // user-authenticated call wherever it was told.
                    resolved = await resolveApp(req.resource_app, appHost);
                    if (!resolved?.hostname) return refuse(t('capability.refusedResource'));
                    if (!isAttestableHost(resolved.hostname)) {
                        return refuse(t('capability.refusedResource'));
                    }

                    // And check the host that answered IS the app we resolved.
                    const resourceAtt = await inspectAttestation(resolved.hostname);
                    if (!attestationMatchesResolution(resourceAtt, resolved)) {
                        return refuse(t('capability.refusedResource'));
                    }
                }

                // Saved details for this service and kind, one per account, if
                // the holder gave some before. Looked up by the service's
                // ATTESTED id. A holder folder's setup is a key the wallet
                // derives, never something kept here. The account the app
                // named, when it named one, is the one offered first;
                // otherwise the one used most recently.
                const choices =
                    !req.setup && req.capability.kind !== 'app_storage' && resolved?.app_id
                        ? await keptSetups(resolved.app_id, req.capability.kind)
                        : [];
                const hinted = req.capability.options.account;
                const saved = (hinted && choices.find((k) => k.account === hinted)) || choices[0] || null;

                if (cancelled) return;
                setRequesterAppId(appId);
                setRequesterName(requester?.display_name || requester?.name || '');
                setPending(req);
                setResource(resolved);
                // Replaced whole, form or no form: nothing typed for an
                // earlier reading of the request is carried into this one.
                setSetup(req.setup ?? null);
                setAnswers(req.setup ? initialAnswers(req.setup.fields, { email: prefillEmailFor(appHost) }) : {});
                setAnswered({});
                setMissing([]);
                setSecretsSoFar([]);
                setSecretNamesSoFar([]);
                setKept(saved);
                setKeptChoices(choices);
                setUseKept(!!saved);
                // The service's own approvals come first, so the holder is not
                // asked to type a credential into a service that has nowhere
                // to keep it yet.
                const queue = req.setup?.prerequisites ?? [];
                chain.current = { queue, index: 0, awaiting: '', running: queue.length > 0 };
                setPhase(queue.length > 0 ? 'prerequisite' : 'ready');
            } catch (e) {
                // The app no longer has this ask (answered elsewhere, or it
                // expired): stop listing it on Access. Anything else, such as
                // no signal, leaves it listed for another go.
                if (e instanceof CapabilityError && (e.status === 404 || e.status === 410)) {
                    void useCapabilityAsksStore.getState().dismiss(nonce);
                }
                if (!cancelled) refuse(e instanceof Error ? e.message : String(e));
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [appHost, nonce, chained, refuse, t]);

    /**
     * Deny the whole ask and leave. Used by the Deny button and by a
     * prerequisite the holder turned down: an approval the service cannot hold
     * the credential without is not one the wallet can go on to mint.
     */
    const denyAndLeave = useCallback(async () => {
        setPhase('working');
        try {
            await deliverCapabilityOutcome({ appHost, nonce, status: 'denied' });
        } catch {
            // The holder's decision stands whatever the app heard. Telling them
            // the denial "failed" would suggest access was granted.
        }
        if (pending && resource) {
            useCapabilitiesStore.getState().record({
                appId: requesterAppId,
                appName: requesterName || undefined,
                resourceAppId: resource.app_id ?? '',
                resourceAppName: resource.display_name,
                kind: pending.capability.kind,
                resourceLabel: pending.capability.resource_label,
                permissions: pending.capability.permissions,
                decision: 'denied',
                grantedAt: Math.floor(Date.now() / 1000),
            });
        }
        void useCapabilityAsksStore.getState().dismiss(nonce);
        if (chained) recordChainOutcome(nonce, 'denied');
        leave();
    }, [appHost, nonce, chained, pending, resource, requesterAppId, requesterName, leave]);

    // Held in refs so `runChain` below can stay dependency-free: its identity
    // changing would fire the focus effect's cleanup, which is the one signal
    // that tells the chain this screen was really left.
    const denyRef = useRef(denyAndLeave);
    const routerRef = useRef(router);
    useEffect(() => {
        denyRef.current = denyAndLeave;
        routerRef.current = router;
    });

    /**
     * Run the service's own approvals, one at a time, on this stack.
     *
     * Each is an ordinary capability ask with its own nonce, so it is pushed as
     * another instance of this screen and reports its decision back under that
     * nonce. The step is only read once this screen has actually been left and
     * come back: a push does not blur synchronously, so reading straight after
     * one would find no decision and mistake it for a refusal.
     */
    const runChain = useCallback(() => {
        const c = chain.current;
        if (!c.running) return;

        if (c.awaiting) {
            if (!leftScreen.current) return;
            // Back from one. No decision recorded means the holder left that
            // screen without making one, which is a refusal, and a service
            // that cannot hold the credential cannot be given it.
            const outcome = takeChainOutcome(c.awaiting);
            c.awaiting = '';
            if (outcome !== 'approved') {
                c.running = false;
                console.log('[CAPABILITY] a prerequisite approval was not granted; denying the ask');
                void denyRef.current();
                return;
            }
            c.index += 1;
        }

        const next = c.queue[c.index];
        if (!next) {
            c.running = false;
            setPhase('ready');
            return;
        }
        c.awaiting = next.nonce;
        leftScreen.current = false;
        routerRef.current.push({
            pathname: '/capability-request',
            params: { app_host: next.app_host, nonce: next.nonce, chain: '1' },
        });
    }, []);

    // The first step. The screen is already focused when the request finishes
    // loading, so no focus event is coming to start it.
    useEffect(() => {
        if (phase === 'prerequisite') runChain();
    }, [phase, runChain]);

    useFocusEffect(
        useCallback(() => {
            runChain();
            // Only ever on a real blur, because this callback never changes.
            return () => {
                leftScreen.current = true;
            };
        }, [runChain]),
    );

    const permissionLine = useMemo(() => {
        if (!pending) return '';
        return joinPermissions(pending.capability.permissions, t);
    }, [pending, t]);

    /** A grant that stands, as the Access tab lists it. */
    const recordGrant = (granted: GrantedCapability, expiresUnix: number, secretLabels: string[]) => {
        if (!pending || !resource) return;
        useCapabilitiesStore.getState().record({
            appId: requesterAppId,
            appName: requesterName || undefined,
            resourceAppId: resource.app_id ?? '',
            resourceAppName: resource.display_name,
            kind: pending.capability.kind,
            resourceLabel: pending.capability.resource_label,
            permissions: pending.capability.permissions,
            decision: 'approved',
            capabilityId: granted.capability_id,
            grantedAt: Math.floor(Date.now() / 1000),
            expiresAt: expiresUnix,
            // That a credential was handed over, and what the service
            // called it. Never what it was: the values are in the secure
            // store under the service's key (setup-keep), not on a record
            // the Access tab reads and the grants index describes.
            setupProvided: secretLabels.length > 0,
            secretLabels: secretLabels.length > 0 ? secretLabels : undefined,
            // Where to list and revoke it later: exactly where it was
            // minted. Resolving `resource_app` again would find the app,
            // not its storage.
            serviceUrl: pending.service_url,
            unattended: pending.capability.options.unattended === true || undefined,
            ...declaredConnection(granted.service_result),
        });
    };

    /**
     * The service's form for an account other than the one on offer. A service
     * that grants something instead has granted what the holder did not choose:
     * it is taken back at once, and if it cannot be, it is listed under Access
     * so that they can.
     */
    const askForAnother = async (): Promise<SetupRequirement> => {
        if (!pending || !resource?.hostname) throw new Error(t('capability.failedBody'));
        const expiresUnix = expiryFor(pending.capability.kind);
        const outcome = await createCapability({
            resourceHost: resource.hostname,
            subjectAppId: requesterAppId,
            pending,
            expiresUnix,
            setup: ANOTHER_ACCOUNT,
        });
        if (outcome.status === 'incomplete') return outcome.requirement;
        console.warn(`[CAPABILITY] ${resource.hostname} granted access when asked for its form; taking it back`);
        try {
            await revokeCapability(resource.hostname, outcome.granted.capability_id, pending.service_url);
        } catch (e) {
            recordGrant(outcome.granted, expiresUnix, []);
            throw e;
        }
        throw new Error(t('capability.failedBody'));
    };

    /** "Enter different details": the form takes the place of what was saved. */
    const onUseOther = async () => {
        setPhase('working');
        try {
            const requirement = await askForAnother();
            setServiceMessage('');
            setMissing([]);
            setAnswered({});
            setSecretsSoFar([]);
            setSecretNamesSoFar([]);
            setSetup(requirement);
            setAnswers(initialAnswers(requirement.fields, { email: prefillEmailFor(appHost) }));
            setUseKept(false);
            setPhase('ready');
        } catch (e) {
            const reason = e instanceof Error ? e.message : String(e);
            console.warn(`[CAPABILITY] no form for different details: ${reason}`);
            if (!shown.current) return;
            setPhase('ready');
            Alert.alert(t('capability.failedTitle'), reason);
        }
    };

    const onApprove = async () => {
        if (!pending || !resource?.hostname) return;

        // Check what is required before the round trip. The service would
        // refuse an empty field anyway, and a network error is a poor way to
        // learn that something was not filled in.
        if (setup) {
            const gaps = missingRequired(setup.fields, answers);
            if (gaps.length > 0) {
                setMissing(gaps);
                return;
            }
        }
        setMissing([]);
        setServiceMessage('');
        setPhase('working');

        // Everything the holder has typed across every step of this approval,
        // or what this phone kept from an earlier one. Built here, sent once.
        const resupplying = !setup && useKept && !!kept;
        const payload = setup
            ? { ...answered, ...setupPayload(setup.fields, answers) }
            : resupplying
              ? resupplyPayload(kept)
              : undefined;

        // A grant code from a sign-in is a secret too: single use, so it is
        // never prefilled or re-supplied; what the service returns as `keep`
        // is what stands in for it next time.
        const stepSecretFields = (setup?.fields ?? []).filter(
            (f) => (f.kind === 'secret' || f.kind === 'oauth') && String(answers[f.name] ?? '').length > 0,
        );
        const stepSecrets = stepSecretFields.map((f) =>
            f.kind === 'oauth'
                ? t('capability.setup.oauthGiven', { provider: f.oauth?.provider ?? '' })
                : f.title,
        );
        const secretsGiven = resupplying
            ? (kept.secretLabels ?? [])
            : [...secretsSoFar, ...stepSecrets.filter((s) => !secretsSoFar.includes(s))];
        const secretNames = resupplying
            ? kept.secrets
            : [
                ...secretNamesSoFar,
                ...stepSecretFields.map((f) => f.name).filter((n) => !secretNamesSoFar.includes(n)),
            ];

        try {
            const expiresUnix = expiryFor(pending.capability.kind);

            // A holder folder is opened with a key the WALLET supplies, derived
            // for the app it attested (never an id from the request, or one app
            // could ask for another's folder). Added only to what is sent, not
            // to `payload`: that is kept in state for a follow-up question, and
            // the key has no reason to sit there. Never logged.
            const mintSetup =
                pending.capability.kind === 'app_storage'
                    ? {
                        ...payload,
                        key_b64: await holderFolderKeyB64(requesterAppId),
                        unattended: pending.capability.options.unattended === true,
                    }
                    // The holder turned the saved account down and the form
                    // that came back was left with no answer to send.
                    : kept && !resupplying && Object.keys(payload ?? {}).length === 0
                      ? ANOTHER_ACCOUNT
                      : payload;

            const mint = () =>
                createCapability({
                    resourceHost: resource.hostname,
                    subjectAppId: requesterAppId,
                    pending,
                    expiresUnix,
                    setup: mintSetup,
                });
            let outcome;
            try {
                outcome = await mint();
            } catch (e) {
                // The service refused the details this phone had kept (the
                // password was changed at the provider, say). There is no form
                // on screen to edit, so ask the service what it needs, which
                // it answers with the form, and draw that with the saved
                // non-secret answers and the service's own sentence. Never
                // granted from here: the account the service still holds may
                // not be the one that was on screen.
                if (resupplying && isProviderRefusal(e)) {
                    console.log(
                        `[CAPABILITY] ${resource.hostname} refused the saved details; asking for them again`,
                    );
                    const requirement = await askForAnother();
                    setUseKept(false);
                    setServiceMessage(e.message || t('capability.setup.refusedFallback'));
                    setSetup(requirement);
                    setAnswers(
                        initialAnswers(requirement.fields, {
                            previous: nonSecretAnswers(kept),
                            email: prefillEmailFor(appHost),
                        }),
                    );
                    setPhase('ready');
                    return;
                } else if (!isStaleTenantKey(e) || !resource.app_id) {
                    throw e;
                } else {
                    // The resource service was upgraded and this holder has
                    // not yet approved its new measurement for their own vault
                    // key. That approval is what a Drive login does; the
                    // holder is right here, so do it now and mint once more,
                    // instead of showing them a vault error they can only fix
                    // by signing in to Drive again.
                    console.warn(
                        `[CAPABILITY] ${resource.hostname} reports a stale tenant key (${e.message}); approving its measurement and retrying`,
                    );
                    const key = await rearmTenantKeyAt({
                        host: resource.hostname,
                        appId: resource.app_id,
                        appHost,
                    });
                    console.log(`[CAPABILITY] tenant key ${key.status} on ${resource.hostname}`);
                    outcome = await mint();
                }
            }

            // One more question: a mail server that could not be found from the
            // address, say. Keep what was answered, draw the new step, and stay
            // on this screen. Nothing was granted and nothing failed. After a
            // re-supply the question means the kept answers were not enough
            // (the service asks afresh after a restart with a changed schema):
            // the saved non-secret answers start the form, the secrets do not.
            if (outcome.status === 'incomplete') {
                console.log(
                    `[CAPABILITY] ${resource.hostname} needs more before it can grant this; asking`,
                );
                setUseKept(false);
                setAnswered(resupplying ? {} : (payload ?? {}));
                setSecretsSoFar(resupplying ? [] : secretsGiven);
                setSecretNamesSoFar(resupplying ? [] : secretNames);
                setSetup(outcome.requirement);
                const next = initialAnswers(outcome.requirement.fields, {
                    previous: resupplying ? nonSecretAnswers(kept) : answers,
                    email: prefillEmailFor(appHost),
                });
                setAnswers(next);
                setAutoSignIn(onlySignInLeft(outcome.requirement.fields, next));
                setPhase('ready');
                return;
            }

            const granted = outcome.granted;
            // What the service says it connected: the account, and whose and
            // which product it is. The wallet groups by it and never names
            // any of it itself.
            const declared = declaredConnection(granted.service_result);

            // Keep what worked, so the next ask for this service sends it on a
            // tap. Only when something was sent: an approval that needed no
            // setup has nothing to keep, and a holder folder's key is derived,
            // not kept. Replaces an earlier record, which is how a changed
            // password is corrected. Best effort: a failed keep costs one form
            // next time, not this approval.
            if (payload && Object.keys(payload).length > 0 && resource.app_id &&
                pending.capability.kind !== 'app_storage') {
                try {
                    await keepSetup({
                        serviceAppId: resource.app_id,
                        kind: pending.capability.kind,
                        account: declared.account ?? (resupplying ? kept.account : undefined),
                        answers: payload,
                        secrets: secretNames,
                        secretLabels: secretsGiven.length > 0 ? secretsGiven : undefined,
                        kept: granted.keep ?? (resupplying ? kept.kept : undefined),
                    });
                } catch (e) {
                    console.warn(
                        `[CAPABILITY] the details could not be kept on this device: ${e instanceof Error ? e.message : String(e)}`,
                    );
                }
            }

            // The mint is what the holder approved: the record comes first,
            // whatever the app then hears. On 2026-09-18 the report below
            // failed and the wallet kept no trace of a grant that stood.
            recordGrant(granted, expiresUnix, secretsGiven);
            // So a recovered phone knows to ask this service what it holds.
            // Best effort, off the holder's path: it never throws, and a failed
            // upload is retried the next time the Access tab opens.
            void syncGrantsIndex({ interactive: true });
            void useCapabilityAsksStore.getState().dismiss(nonce);

            // Tell the app that asked. A capability minted at a service_url
            // was minted at that app's own host: the mint is the report, and
            // the nonce route has nothing more to learn (the runtime consumed
            // the nonce with the mint). Elsewhere the report is best effort:
            // the grant stands whether or not the app could be told.
            if (!pending.service_url) {
                try {
                    await deliverCapabilityOutcome({ appHost, nonce, status: 'approved', granted });
                } catch (e) {
                    console.warn(`[CAPABILITY] the app could not be told the outcome: ${e instanceof Error ? e.message : String(e)}`);
                }
            }

            if (chained) {
                // Running under another approval: report and return to it
                // rather than making the holder dismiss a screen mid-flow.
                recordChainOutcome(nonce, 'approved');
                leave();
                return;
            }
            // An address typed by hand that just connected is worth keeping,
            // so the next approval offers it. Asked, never assumed, and not
            // on a re-supply, where nothing new was typed.
            const emails =
                !resupplying && setup
                    ? newEmails(setup.fields, { ...payload, ...answers }, useProfileStore.getState().profile)
                    : [];
            if (emails.length === 0) {
                // Nothing to ask: no page to say it worked. Back, with the
                // message strip.
                notify(t('capability.doneTitle'), t('capability.doneBody', { app: requesterName || idLabel(requesterAppId, 16) }));
                leave();
                return;
            }
            // The done page stays only to ask about the new addresses.
            setOfferEmails(emails);
            setPhase('done');
        } catch (e) {
            // The provider behind the service refused the details themselves.
            // Not a failure of the wallet or of the service, so the holder
            // stays on the form and edits. Deliberately not logged: the
            // service's sentence is the only account of why, and it can quote
            // back what was typed.
            if (isProviderRefusal(e)) {
                setServiceMessage(e.message || t('capability.setup.refusedFallback'));
                setPhase('ready');
                return;
            }
            // Visibly failed. The app must not be told it succeeded. Logged
            // too: the alert is the only place this used to appear, and a
            // holder's exported log then said nothing about why the grant
            // was refused.
            console.warn(
                `[CAPABILITY] approval failed for ${requesterAppId} on ${resource.hostname}: ${e instanceof Error ? e.message : String(e)}`,
            );
            if (!shown.current) return;
            setPhase('ready');
            Alert.alert(
                t('capability.failedTitle'),
                e instanceof Error ? e.message : t('capability.failedBody'),
            );
        }
    };

    const setAnswer = useCallback((name: string, value: string | boolean) => {
        setAnswers((prev) => ({ ...prev, [name]: value }));
        setMissing((prev) => prev.filter((n) => n !== name));
    }, []);

    // A field answered by signing in at a provider: the service runs the
    // flow on its own attested host (checked here, against the host the
    // wallet resolved and attested) and hands back a one-time grant code.
    // Kept as the holder's own statement, not a verified one: the service
    // checked the sign-in against this address, but that is its word, and the
    // wallet records as verified only what it verified itself.
    const addEmail = useCallback((email: string) => {
        const now = Math.floor(Date.now() / 1000);
        const res = useProfileStore.getState().mergeAttribute(
            {
                key: 'email',
                label: attributeLabel('email'),
                value: email,
                source: 'manual',
                acquiredAt: now,
                updatedAt: now,
            },
            ATTRIBUTE_MAP.email?.multiValued ?? true,
        );
        if (res.status !== 'conflict') setAddedEmails((a) => [...a, email]);
    }, []);

    const onOAuth = useCallback(
        async (field: SetupField) => {
            if (!field.oauth || !resource?.hostname) {
                throw new SetupOAuthError('the sign-in cannot start');
            }
            const code = await runSetupOAuth(field.oauth, resource.hostname);
            setAutoSubmit(true);
            return code;
        },
        [resource],
    );

    // The step that is only a sign-in: open it now (see autoSignIn). A
    // cancelled or failed sign-in leaves the step on screen with its own
    // "Continue with …" button and Deny.
    useEffect(() => {
        const field = autoSignIn;
        if (!field || phase !== 'ready') return;
        setAutoSignIn(null);
        void onOAuth(field).then(
            (code) => setAnswer(field.name, code),
            (e) => {
                setAutoSubmit(false);
                if (!(e as { cancelled?: boolean })?.cancelled) {
                    setServiceMessage(t('capability.setup.oauthFailed', { provider: field.oauth?.provider ?? '' }));
                }
            },
        );
    }, [autoSignIn, phase, onOAuth, setAnswer, t]);

    // A completed sign-in sends the step once its answer is in.
    useEffect(() => {
        if (!autoSubmit || !setup || phase !== 'ready') return;
        if (missingRequired(setup.fields, answers).length > 0) return;
        setAutoSubmit(false);
        void onApprove();
        // onApprove is rebuilt every render; this runs on the answer arriving.
    }, [autoSubmit, setup, answers, phase]);

    // A grant that needs details (an account at a provider) is connecting an
    // account; one that needs nothing, or re-sends what this phone kept, is
    // approved as it stands.
    const connecting = !!setup && setup.fields.length > 0;
    const canSubmit = !setup || missingRequired(setup.fields, answers).length === 0;
    const signInPending = !!setup && onlySignInLeft(setup.fields, answers) !== null;

    const serviceName = resource?.display_name || resource?.name || '';
    // The service can be the app that asks: one party, not two.
    const askerIsService = !!resource?.app_id && resource.app_id.toLowerCase() === requesterAppId.toLowerCase();

    return (
        <RNView style={styles.screen}>
            <SubPageHeader title={t('capability.title')} />
            {/* The form can put a masked field low on a screen that already
                carries two identity cards. No offset: this view begins below
                the header, so its bottom is the screen bottom and the plain
                keyboard height is exactly right. */}
            <KeyboardAvoidingView
                style={styles.fill}
                behavior={Platform.OS === 'ios' ? 'padding' : undefined}
                keyboardVerticalOffset={0}
            >
            <ScrollView
                // Room for the last field to scroll clear of the keyboard, but
                // only when there is a form; otherwise this is empty scroll.
                contentContainerStyle={[
                    styles.body,
                    { paddingBottom: insets.bottom + (setup ? 120 : 24) },
                ]}
                showsVerticalScrollIndicator={false}
                keyboardShouldPersistTaps="handled"
            >
                {(phase === 'loading' || phase === 'prerequisite') && (
                    <RNView style={styles.centre}>
                        <ActivityIndicator size="large" color={p.blue} />
                        <Text style={styles.meta}>
                            {t(phase === 'prerequisite' ? 'capability.setup.preparing' : 'capability.verifying')}
                        </Text>
                    </RNView>
                )}

                {phase === 'refused' && (
                    <>
                        <RNView style={styles.centre}>
                            <Ionicons name="alert-circle-outline" size={48} color={p.danger} />
                        </RNView>
                        <Text style={styles.heading}>{t('capability.refusedTitle')}</Text>
                        {/* No approve button, deliberately: durable authority
                            over data must not be approvable against a claimant
                            the wallet could not verify. */}
                        <Text style={styles.text}>{refusal}</Text>
                        <Pressable style={styles.doneButton} onPress={() => router.back()}>
                            <Text style={styles.doneButtonText}>{t('common.close')}</Text>
                        </Pressable>
                    </>
                )}

                {phase === 'done' && (
                    <>
                        <RNView style={styles.centre}>
                            <Ionicons name="checkmark-circle" size={48} color={p.green} />
                        </RNView>
                        <Text style={styles.heading}>{t('capability.doneTitle')}</Text>
                        <Text style={styles.text}>
                            {t('capability.doneBody', { app: requesterName || idLabel(requesterAppId, 16) })}
                        </Text>
                        {offerEmails.map((email) => {
                            const added = addedEmails.includes(email);
                            return (
                                <RNView key={email} style={styles.offer}>
                                    <Text style={styles.text}>
                                        {added
                                            ? t('capability.setup.emailAdded', { email })
                                            : t('capability.setup.addEmailBody', { email })}
                                    </Text>
                                    {!added && (
                                        <Pressable style={styles.secondary} onPress={() => addEmail(email)}>
                                            <Text style={styles.secondaryText}>{t('capability.setup.addEmail')}</Text>
                                        </Pressable>
                                    )}
                                </RNView>
                            );
                        })}
                        <Pressable style={styles.doneButton} onPress={() => router.back()}>
                            <Text style={styles.doneButtonText}>{t('common.done')}</Text>
                        </Pressable>
                    </>
                )}

                {(phase === 'ready' || phase === 'working') && pending && resource && (
                    <>
                        <Text style={styles.heading}>{t('capability.heading')}</Text>

                        {/* Why a second screen appeared under the first one. */}
                        {chained && <Text style={styles.text}>{t('capability.setup.chainNote')}</Text>}

                        {/* Who is asking. Verified, never echoed from the request. */}
                        <RNView style={styles.card}>
                            <RNView style={styles.line}>
                                <Text style={styles.lineLabel}>{t('capability.whoLabel')}</Text>
                                <Text style={styles.lineValue}>
                                    {requesterName || t('capability.unnamedApp')}
                                </Text>
                                <Text style={styles.mono}>{requesterAppId}</Text>
                            </RNView>
                            <RNView style={styles.metaRow}>
                                <Ionicons name="shield-checkmark" size={16} color={p.green} />
                                <Text style={styles.meta}>{t('capability.attested')}</Text>
                            </RNView>
                        </RNView>

                        {/* What of yours. The second identity. */}
                        <RNView style={styles.card}>
                            <RNView style={styles.line}>
                                <Text style={styles.lineLabel}>{t('capability.whatLabel')}</Text>
                                <Text style={styles.lineValue}>
                                    {/* The generic line was written for a folder
                                        ("Read and Create and change X in your Y")
                                        and reads like storage for everything else.
                                        A kind may therefore own its own line; the
                                        generic one is the fallback, so adding a
                                        kind never requires adding a sentence. */}
                                    {t(
                                        [
                                            `capability.resourceLineByKind.${pending.capability.kind}`,
                                            'capability.resourceLine',
                                        ],
                                        {
                                            permissions: permissionLine,
                                            resource: pending.capability.resource_label,
                                            service: serviceName,
                                        },
                                    )}
                                </Text>
                            </RNView>
                            <RNView style={styles.metaRow}>
                                <Ionicons name="shield-checkmark" size={16} color={p.green} />
                                <Text style={styles.meta}>{t('capability.resourceAttested', { service: serviceName })}</Text>
                            </RNView>
                        </RNView>

                        <Text style={styles.text}>
                            {t(`capability.explain.${pending.capability.kind}`, {
                                app: requesterName || t('capability.unnamedApp'),
                            })}
                        </Text>
                        {/* Said in its own sentence, not folded into the one
                            above: an app that keeps a copy of the key and works
                            without the phone is a different thing to agree to,
                            and the holder should see that it is. */}
                        {pending.capability.kind === 'app_storage' &&
                            pending.capability.options.unattended && (
                            <Text style={styles.text}>{t('capability.appStorageUnattended')}</Text>
                        )}

                        <RNView style={styles.card}>
                            <RNView style={styles.line}>
                                <Text style={styles.lineLabel}>{t('capability.howLongLabel')}</Text>
                                <Text style={styles.lineValue}>
                                    {/* 0 means it stands until revoked. Rendered as a
                                        date it would read 1 January 1970. */}
                                    {expiryFor(pending.capability.kind) === 0
                                        ? t('capability.untilRevoked')
                                        : new Date(expiryFor(pending.capability.kind) * 1000).toLocaleDateString()}
                                </Text>
                            </RNView>
                            {/* Name the service that holds the data, which is
                                where the revoke button lives. Saying "the service
                                that holds your data" sent someone to the app that
                                was ASKING, which has no such option. */}
                            <Text style={styles.meta}>
                                {t('capability.revokeHint')}
                            </Text>
                        </RNView>

                        {/* What this phone kept from an earlier approval of
                            the same service: sent on the tap, unless the
                            holder wants to enter different details, in which
                            case the service asks with its form. */}
                        {!setup && kept && useKept && (
                            <RNView style={styles.card}>
                                <Text style={styles.lineLabel}>{t('capability.setup.savedLabel')}</Text>
                                {/* Several accounts saved here: which one this
                                    app gets is the holder's pick, never a
                                    guess. */}
                                {keptChoices.length > 1 && (
                                    <RNView style={styles.choices}>
                                        <Text style={styles.meta}>{t('capability.setup.whichAccount')}</Text>
                                        {keptChoices.map((choice) => {
                                            const on = choice === kept;
                                            return (
                                                <Pressable
                                                    key={choice.account || choice.label || String(choice.keptAt)}
                                                    style={[styles.choice, on && styles.choiceOn]}
                                                    onPress={() => setKept(choice)}
                                                    disabled={phase === 'working'}
                                                    accessibilityRole="radio"
                                                    accessibilityState={{ selected: on }}
                                                >
                                                    <Ionicons
                                                        name={on ? 'radio-button-on' : 'radio-button-off'}
                                                        size={18}
                                                        color={on ? p.blue : p.textMuted}
                                                    />
                                                    <Text style={styles.choiceText}>
                                                        {choice.account || choice.label || serviceName}
                                                    </Text>
                                                </Pressable>
                                            );
                                        })}
                                    </RNView>
                                )}
                                <Text style={styles.text}>
                                    {kept.label
                                        ? t('capability.setup.savedBody', {
                                            label: kept.label,
                                            service: serviceName,
                                        })
                                        : t('capability.setup.savedBodyNoLabel', { service: serviceName })}
                                </Text>
                                <Text style={styles.meta}>{t('capability.setup.keptNote')}</Text>
                                <Pressable
                                    onPress={onUseOther}
                                    disabled={phase === 'working'}
                                    hitSlop={8}
                                >
                                    <Text style={styles.link}>{t('capability.setup.useOther')}</Text>
                                </Pressable>
                            </RNView>
                        )}

                        {/* What the service needs from the holder, drawn from
                            the schema it declared. Under the ask, so the grant
                            has been read before anything is typed. */}
                        {setup && setup.fields.length > 0 && (
                            <RNView style={styles.card}>
                                <Text style={styles.lineLabel}>{t('capability.setup.formLabel')}</Text>
                                {!!setup.message && <Text style={styles.text}>{setup.message}</Text>}

                                <SetupForm
                                    fields={setup.fields}
                                    answers={answers}
                                    onChange={setAnswer}
                                    missing={missing}
                                    disabled={phase === 'working'}
                                    onOAuth={onOAuth}
                                    emailSuggestions={emailSuggestions}
                                />

                                {/* Where what is typed goes. The holder is entering a credential on
                                    a screen, and is owed that sentence. */}
                                <Text style={styles.meta}>
                                    {askerIsService
                                        ? t('capability.setup.privacyNoteSame', { service: serviceName })
                                        : t('capability.setup.privacyNote', { service: serviceName })}
                                </Text>

                                {missing.length > 0 && (
                                    <Text style={styles.error}>{t('capability.setup.incomplete')}</Text>
                                )}

                                {/* The provider's own words about why it said
                                    no. The fields above stay as they were. */}
                                {!!serviceMessage && (
                                    <RNView style={styles.refusal}>
                                        <Text style={styles.refusalTitle}>
                                            {t('capability.setup.refusedTitle', { service: serviceName })}
                                        </Text>
                                        <Text style={styles.refusalBody}>{serviceMessage}</Text>
                                    </RNView>
                                )}
                            </RNView>
                        )}

                        {/* What the button does is what it says. A grant that
                            needs an account connected says "Connect account",
                            and is not offered until the account is named;
                            while a sign-in at the provider is all that is
                            left, that sign-in is the action and this button
                            steps aside. */}
                        <RNView style={styles.actions}>
                            {/* Deny is a first-class action, not a dismissal. */}
                            <Pressable
                                style={styles.declineButton}
                                onPress={denyAndLeave}
                                disabled={phase === 'working'}
                            >
                                <Text style={styles.declineButtonText}>{t('capability.deny')}</Text>
                            </Pressable>
                            {(phase === 'working' || !signInPending) && (
                                <Pressable
                                    style={[styles.affirmButton, (phase === 'working' || !canSubmit) && styles.buttonIdle]}
                                    onPress={onApprove}
                                    disabled={phase === 'working' || !canSubmit}
                                >
                                    {phase === 'working' ? (
                                        <ActivityIndicator color={p.onGreen} />
                                    ) : (
                                        <Text style={styles.affirmButtonText}>
                                            {t(connecting ? 'capability.setup.connectAccount' : 'capability.approve')}
                                        </Text>
                                    )}
                                </Pressable>
                            )}
                        </RNView>
                    </>
                )}
            </ScrollView>
            </KeyboardAvoidingView>
        </RNView>
    );
}

// What only this screen has; the rest is the task look (components/task-styles).
const makeStyles = (p: Palette) => StyleSheet.create({
    fill: { flex: 1 },
    centre: { alignItems: 'center', marginVertical: 24, gap: 12 },
    offer: { gap: 10 },
    choices: { gap: 6 },
    choice: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 10,
        paddingVertical: 10,
        paddingHorizontal: 12,
        borderRadius: 10,
        borderWidth: 1,
        borderColor: p.border,
    },
    choiceOn: { borderColor: p.blue },
    choiceText: { fontSize: 14, color: p.textPrimary, flex: 1 },
    heading: { fontSize: 20, fontWeight: '700', color: p.textPrimary },
    text: { fontSize: 14, color: p.textSecondary, lineHeight: 21 },
    mono: { fontSize: 12, fontFamily: MONO, color: p.textMuted },
    refusal: {
        backgroundColor: p.dangerBg,
        borderWidth: 1,
        borderColor: p.dangerBorder,
        borderRadius: 10,
        padding: 12,
        gap: 4,
    },
    refusalTitle: { fontSize: 13, fontWeight: '600', color: p.dangerText },
    refusalBody: { fontSize: 13, color: p.dangerText, lineHeight: 19 },
    // Keeping an address the holder typed: an offer, quieter than the task's
    // own buttons.
    secondary: {
        backgroundColor: p.card,
        borderWidth: 1,
        borderColor: p.border,
        borderRadius: 12,
        paddingVertical: 14,
        alignItems: 'center',
    },
    secondaryText: { fontSize: 15, fontWeight: '600', color: p.textPrimary },
    link: { fontSize: 15, fontWeight: '600', color: p.blue },
});
