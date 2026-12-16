// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The attribute-acquisition step of a sign-in: what the app asked for and
 * the holder does not have yet, gathered by an ID check, an account import, a
 * check of an address already held, or typing. Continue is open once every
 * essential attribute is present.
 */

import Ionicons from '@expo/vector-icons/Ionicons';
import { useRouter, type Href } from 'expo-router';
import * as WebBrowser from 'expo-web-browser';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
    ActivityIndicator,
    Alert,
    KeyboardAvoidingView,
    Modal,
    Platform,
    Pressable,
    ScrollView,
    StyleSheet,
    TextInput,
    View as RNView,
} from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { Trans, useTranslation } from 'react-i18next';

import { BirthdateField } from '@/components/BirthdateField';
import { Text, usePalette, type Palette } from '@/components/Themed';
import { ValueList } from '@/components/ValueList';
import { isVerified } from '@/services/attribute-verified';
import {
    attributeLabel,
    getProfileValue,
    govValueKey,
    isEmailVerified,
    selfAssertedValue,
    setProfileValue,
} from '@/services/attributes';
import { snapshotDisclosed } from '@/services/consent';
import { getDeviceAttribute } from '@/services/device-attributes';
import { ensureDeviceKey, generateCanonicalDid, generateDid, generatePairwiseSeed } from '@/services/did';
import { linkProviderViaIdP, PROVIDERS } from '@/services/identity';
import { applyProviderImport } from '@/services/provider-import';
import { assuranceFor, getRequiredMissing, isEssential } from '@/services/sign-in-attributes';
import type { AttributeRequirements } from '@/services/sign-in-payload';
import { takeRecoveredPairwiseSeed } from '@/services/sovereign';
import { isCodedAttribute } from '@/services/value-sets';
import { useCardAddressCheck } from '@/hooks/useCardAddressCheck';
import { useConsentStore } from '@/stores/consent';
import { useProfileStore } from '@/stores/profile';
import { appName } from '@/utils/app-name';
import { attributeInputProps } from '@/utils/attribute-input';
import type { AttestationResult } from '../../../modules/native-ratls/src/NativeRaTls.types';

const PROVIDER_ICONS: Record<string, keyof typeof Ionicons.glyphMap> = {
    google: 'logo-google',
    microsoft: 'logo-microsoft',
    github: 'logo-github',
    linkedin: 'logo-linkedin',
};

export function AttributeAcquisitionStep({
    rpId,
    appName: appNameProp,
    privacyPolicyUrl,
    missingAttributes,
    attributeRequirements,
    attestation,
    onComplete,
    onCancel,
}: {
    rpId: string;
    appName?: string;
    privacyPolicyUrl?: string;
    missingAttributes: string[];
    attributeRequirements?: AttributeRequirements;
    attestation: AttestationResult | null;
    onComplete: () => void;
    onCancel: () => void;
}) {
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const acqStyles = useMemo(() => makeAcqStyles(p), [p]);
    const { t } = useTranslation();
    const { updateProfile, setAttribute, createProfile } = useProfileStore();
    const profile = useProfileStore((s) => s.profile);

    const router = useRouter();
    const [mode, setMode] = useState<'choose' | 'manual'>('choose');
    const [linkingProvider, setLinkingProvider] = useState<string | null>(null);
    const [manualValues, setManualValues] = useState<Record<string, string>>({});
    // The coded attribute (language, nationality, billing country) whose list
    // is open, and the long name of each value picked, shown in its field.
    const [pickerFor, setPickerFor] = useState<string | null>(null);
    const [pickedLabels, setPickedLabels] = useState<Record<string, string>>({});
    const profileCreated = useRef(false);

    // Auto-create a bare profile if one doesn't exist yet
    useEffect(() => {
        if (profile || profileCreated.current) return;
        profileCreated.current = true;
        (async () => {
            try {
                // Guarantee the device signing key exists before deriving the
                // DID: on a fresh install the holder may reach sign-in without
                // having run first-run profile setup, and no onboarding screen
                // creates it.
                await ensureDeviceKey();
                const did = await generateDid();
                // A seed recovered from the sovereign backup takes precedence
                // over minting a fresh one (see routes/(tabs)/index.tsx).
                const pairwiseSeed = (await takeRecoveredPairwiseSeed()) ?? (await generatePairwiseSeed());
                const canonicalDid = await generateCanonicalDid(pairwiseSeed);
                useProfileStore.getState().createProfile({
                    avatarUri: '',
                    locale: getDeviceAttribute('locale'),
                    did,
                    canonicalDid,
                    pairwiseSeed,
                    linkedProviders: [],
                    attributes: [],
                });
            } catch (e: any) {
                console.error('[CONNECT] failed to auto-create profile:', e.message);
            }
        })();
    }, [profile]);

    // Check if all missing attributes are now present in the profile (a 'gov'
    // requirement is only met by a gov-assured value, not a provider/manual one).
    const stillMissing = missingAttributes.filter((attr) => {
        if (!profile) return true;
        if (assuranceFor(attr, attributeRequirements) === 'gov') {
            return !govValueKey(profile, attr);
        }
        // Same resolution as getMissingAttributes, or an attribute answered by
        // its certified twin would show as still outstanding on the very screen
        // asking the holder to supply it.
        return !selfAssertedValue(profile, attr);
    });
    // Essential attributes (per the IdP's attributeRequirements, or the
    // email+name fallback) block Continue; the rest are optional.
    const requiredMissing = getRequiredMissing(stillMissing, attributeRequirements);
    // A gov-assurance claim can only be satisfied by an enclave identity
    // verification, so a "Verify with your ID" path shows when one is missing.
    const hasGovMissing = stillMissing.some(
        (attr) => assuranceFor(attr, attributeRequirements) === 'gov',
    );
    // Importing from an account or typing a value can only supply the details
    // that are NOT government-backed. When everything missing has to come from
    // an ID, those two options lead nowhere, so they are not offered.
    const hasOtherMissing = stillMissing.some(
        (attr) => assuranceFor(attr, attributeRequirements) !== 'gov',
    );
    // The holder's own address, waiting on a check. An email is "missing" here
    // until it is proved, so without this the screen would ask someone who has
    // an address to type it again and stay exactly as stuck.
    const unverifiedEmail = stillMissing.includes('email')
        ? profile?.attributes.find((a) => a.key === 'email' && !isVerified(a) && a.value)?.value
        : undefined;
    // An address or billing country is shared only once the holder's bank has
    // confirmed it: the card check is the way to supply either.
    const needsCardCheck = stillMissing.includes('address') || stillMissing.includes('billing_country');
    const { start: startCardCheck, busy: checkingCard } = useCardAddressCheck();

    // Launch the KYC capture flow (NFC chip read + selfie → verifier enclave →
    // gov-assurance auto-fill). On return, the profile is updated and the gating
    // below recomputes, satisfying the gov claim.
    const handleVerifyIdentity = () => {
        // Cast: the typed-routes union regenerates at build time (the route file
        // is new); the path resolves correctly at runtime.
        router.push({ pathname: '/kyc-capture', params: { from: 'connect' } } as Href);
    };

    const handleLinkProvider = async (providerKey: string) => {
        setLinkingProvider(providerKey);
        try {
            const result = await linkProviderViaIdP(providerKey);
            // In the middle of a sign-in nobody is asked about a value that
            // differs from the holder's: theirs is kept.
            applyProviderImport(result.provider, result.seedAttributes, { conflicts: 'keep' });
        } catch (e: any) {
            if (e.message !== 'Authentication cancelled') {
                Alert.alert(t('connect.linkFailed'), e.message);
            }
        } finally {
            setLinkingProvider(null);
        }
    };

    const handleManualSave = () => {
        const store = useProfileStore.getState();
        for (const attr of missingAttributes) {
            const value = manualValues[attr]?.trim();
            if (!value) continue;
            setProfileValue(store, attr, value, 'manual');
        }
        // An address was just typed, so nobody has checked it and it will not
        // be disclosed. Going straight to the check is the only way this
        // screen leads anywhere: saving it again would change nothing.
        const typed = manualValues['email']?.trim();
        const saved = useProfileStore.getState().profile;
        if (typed && saved && !isEmailVerified(saved, typed)) {
            router.push({ pathname: '/verify-email', params: { email: typed } });
        }
    };


    const displayAppName = appNameProp || appName(rpId);
    // Save is enabled once the essential, typeable fields are filled. Optional
    // fields may be left blank; gov-assurance fields are never hand-typed (they
    // come from ID verification) so they don't gate the manual Save either.
    const manualRequiredFilled = missingAttributes
        .filter((attr) => isEssential(attr, attributeRequirements)
            && assuranceFor(attr, attributeRequirements) !== 'gov')
        .every((attr) => manualValues[attr]?.trim());

    const handleContinue = () => {
        // Log consent in consent history
        useConsentStore.getState().addRecord({
            id: `attr-acq-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
            rpId,
            origin: rpId,
            appName: displayAppName,
            requestedAttributes: missingAttributes,
            approvedAttributes: missingAttributes,
            disclosed: snapshotDisclosed(missingAttributes),
            deniedAttributes: [],
            decision: 'approved',
            persistent: false,
            teeType: attestation?.tee_type ?? 'none',
            enclaveMeasurement: attestation?.mrenclave ?? attestation?.mrtd ?? '',
            codeHash: attestation?.workload_code_hash ?? '',
            consentedAt: Math.floor(Date.now() / 1000),
            expiresAt: 0,
        });
        onComplete();
    };

    return (
        <KeyboardAvoidingView
            style={{ flex: 1 }}
            behavior={Platform.OS === 'ios' ? 'padding' : 'height'}
        >
            <RNView style={{ flex: 1 }}>
                <ScrollView
                    contentContainerStyle={[acqStyles.container, { paddingBottom: 100 + insets.bottom }]}
                    keyboardShouldPersistTaps="handled"
                >
                    <RNView style={acqStyles.iconContainer}>
                        <Ionicons name="person-add-outline" size={36} color={p.action} />
                    </RNView>

                    <Text style={styles.title}>{t('connect.profileNeeded')}</Text>
                    {/* The app name is bold INSIDE the sentence, so the sentence
                        is split at a placeholder rather than concatenated: the
                        name does not sit in the same position in every language. */}
                    <Text style={acqStyles.description}>
                        <Trans
                            i18nKey="connect.profileNeededBody"
                            values={{ app: displayAppName }}
                            components={{ b: <Text style={acqStyles.bold} /> }}
                        />
                    </Text>

                    {/* Data sharing notice */}
                    <RNView style={acqStyles.privacyNotice}>
                        <Ionicons name="shield-outline" size={16} color={p.warnText} />
                        <Text style={acqStyles.privacyNoticeText}>
                            <Trans
                                i18nKey="connect.attributesShared"
                                values={{ app: displayAppName }}
                                components={{ b: <Text style={acqStyles.bold} /> }}
                            />
                        </Text>
                    </RNView>

                    {privacyPolicyUrl ? (
                        <Pressable
                            style={acqStyles.privacyLink}
                            onPress={() => WebBrowser.openBrowserAsync(privacyPolicyUrl)}
                        >
                            <Ionicons name="document-text-outline" size={14} color={p.action} />
                            <Text style={acqStyles.privacyLinkText}>{t('connect.readPrivacyPolicy')}</Text>
                        </Pressable>
                    ) : null}

                    {/* Show what's needed */}
                    <RNView style={acqStyles.attributeList}>
                        {missingAttributes.map((attr) => {
                            const isFilled = !stillMissing.includes(attr);
                            const govVerified = assuranceFor(attr, attributeRequirements) === 'gov';
                            const isOptional = !isEssential(attr, attributeRequirements);
                            const suffix = govVerified
                                ? t('connect.suffixVerifiedId')
                                : isOptional
                                    ? t('connect.suffixOptional')
                                    : '';
                            return (
                                <RNView key={attr} style={acqStyles.attributeRow}>
                                    <Ionicons
                                        name={isFilled ? 'checkmark-circle' : govVerified ? 'shield-checkmark-outline' : 'ellipse-outline'}
                                        size={20}
                                        color={isFilled ? p.approve : govVerified ? p.warnText : p.textMuted}
                                    />
                                    <Text style={[acqStyles.attributeLabel, isFilled && acqStyles.attributeFilled]}>
                                        {attributeLabel(attr)}{suffix}
                                    </Text>
                                    {isFilled && profile && (
                                        <Text style={acqStyles.attributeValue} numberOfLines={1}>
                                            {getProfileValue(profile, attr) ?? ''}
                                        </Text>
                                    )}
                                </RNView>
                            );
                        })}
                    </RNView>

                    {requiredMissing.length === 0 ? (
                        /* Required attributes present: optional ones don't block */
                        <RNView style={acqStyles.readySection}>
                            <Ionicons name="checkmark-circle" size={32} color={p.approve} />
                            <Text style={acqStyles.readyText}>{t('connect.allSet')}</Text>
                        </RNView>
                    ) : mode === 'choose' ? (
                        /* Provider linking options */
                        <>
                            {/* An address is already here, it has just never
                                been checked, so the way on is to prove it
                                rather than type it again. */}
                            {unverifiedEmail && (
                                <>
                                    <Pressable
                                        style={acqStyles.providerButton}
                                        onPress={() =>
                                            router.push({
                                                pathname: '/verify-email',
                                                params: { email: unverifiedEmail },
                                            })
                                        }
                                        disabled={linkingProvider !== null}
                                    >
                                        <Ionicons name="mail-outline" size={20} color="#FFFFFF" />
                                        <Text style={acqStyles.providerButtonText}>
                                            {t('connect.verifyEmailAction', { email: unverifiedEmail })}
                                        </Text>
                                    </Pressable>
                                    <RNView style={acqStyles.privacyNotice}>
                                        <Ionicons name="lock-closed-outline" size={16} color={p.warnText} />
                                        <Text style={acqStyles.privacyNoticeText}>
                                            {t('connect.verifyEmailNotice')}
                                        </Text>
                                    </RNView>
                                    <RNView style={acqStyles.divider}>
                                        <RNView style={acqStyles.dividerLine} />
                                        <Text style={acqStyles.dividerText}>or</Text>
                                        <RNView style={acqStyles.dividerLine} />
                                    </RNView>
                                </>
                            )}
                            {needsCardCheck && (
                                <>
                                    <Pressable
                                        style={acqStyles.providerButton}
                                        onPress={startCardCheck}
                                        disabled={checkingCard || linkingProvider !== null}
                                        testID="connect-card-check"
                                    >
                                        {checkingCard ? (
                                            <ActivityIndicator size="small" color="#FFFFFF" />
                                        ) : (
                                            <Ionicons name="card-outline" size={20} color="#FFFFFF" />
                                        )}
                                        <Text style={acqStyles.providerButtonText}>{t('cardCheck.entry')}</Text>
                                    </Pressable>
                                    <RNView style={acqStyles.privacyNotice}>
                                        <Ionicons name="lock-closed-outline" size={16} color={p.warnText} />
                                        <Text style={acqStyles.privacyNoticeText}>{t('import.fromBankBody')}</Text>
                                    </RNView>
                                    <RNView style={acqStyles.divider}>
                                        <RNView style={acqStyles.dividerLine} />
                                        <Text style={acqStyles.dividerText}>or</Text>
                                        <RNView style={acqStyles.dividerLine} />
                                    </RNView>
                                </>
                            )}
                            {hasGovMissing && (
                                <>
                                    <Pressable
                                        style={acqStyles.providerButton}
                                        onPress={handleVerifyIdentity}
                                        disabled={linkingProvider !== null}
                                    >
                                        <Ionicons name="shield-checkmark-outline" size={20} color="#FFFFFF" />
                                        <Text style={acqStyles.providerButtonText}>{t('connect.verifyWithId')}</Text>
                                    </Pressable>
                                    <RNView style={acqStyles.privacyNotice}>
                                        <Ionicons name="lock-closed-outline" size={16} color={p.warnText} />
                                        <Text style={acqStyles.privacyNoticeText}>{t('connect.govRequiredNotice')}</Text>
                                    </RNView>
                                    {hasOtherMissing && (
                                        <RNView style={acqStyles.divider}>
                                            <RNView style={acqStyles.dividerLine} />
                                            <Text style={acqStyles.dividerText}>or</Text>
                                            <RNView style={acqStyles.dividerLine} />
                                        </RNView>
                                    )}
                                </>
                            )}
                            {hasOtherMissing && (
                            <>
                            <Text style={acqStyles.sectionTitle}>{t('connect.importFromAccount')}</Text>
                            {Object.entries(PROVIDERS).map(([key, config]) => {
                                const isLinking = linkingProvider === key;
                                return (
                                    <Pressable
                                        key={key}
                                        style={acqStyles.providerButton}
                                        onPress={() => handleLinkProvider(key)}
                                        disabled={isLinking || linkingProvider !== null}
                                    >
                                        <Ionicons
                                            name={PROVIDER_ICONS[key] ?? 'globe-outline'}
                                            size={20}
                                            color="#FFFFFF"
                                        />
                                        {isLinking ? (
                                            <ActivityIndicator size="small" color="#FFFFFF" />
                                        ) : (
                                            <Text style={acqStyles.providerButtonText}>
                                                {t('connect.continueWith', { provider: config.displayName })}
                                            </Text>
                                        )}
                                    </Pressable>
                                );
                            })}

                            <RNView style={acqStyles.divider}>
                                <RNView style={acqStyles.dividerLine} />
                                <Text style={acqStyles.dividerText}>or</Text>
                                <RNView style={acqStyles.dividerLine} />
                            </RNView>

                            <Pressable
                                style={acqStyles.manualButton}
                                onPress={() => setMode('manual')}
                            >
                                <Ionicons name="create-outline" size={18} color={p.action} />
                                <Text style={acqStyles.manualButtonText}>{t('connect.enterManually')}</Text>
                            </Pressable>
                            </>
                            )}
                        </>
                    ) : (
                        /* Manual entry form */
                        <>
                            <Text style={acqStyles.sectionTitle}>{t('connect.enterYourInformation')}</Text>
                            {missingAttributes.map((attr) => {
                                if (!stillMissing.includes(attr)) return null;
                                const label = attributeLabel(attr);
                                // Gov-assurance attributes (birthdate_id, nationality_id,
                                // age_over_*) are produced only by an enclave-backed
                                // identity verification, never hand-typed: the ID check
                                // fills them, so the field states the requirement
                                // instead of offering a text box.
                                if (assuranceFor(attr, attributeRequirements) === 'gov') {
                                    return (
                                        <RNView key={attr} style={acqStyles.inputContainer}>
                                            <Text style={acqStyles.inputLabel}>{label}</Text>
                                            <RNView style={acqStyles.privacyNotice}>
                                                <Ionicons name="shield-checkmark-outline" size={16} color={p.warnText} />
                                                <Text style={acqStyles.privacyNoticeText}>{t('connect.filledByIdCheck')}</Text>
                                            </RNView>
                                        </RNView>
                                    );
                                }
                                // A coded value (BCP 47 language, ISO 3166 country)
                                // is picked from the list by its long name in the
                                // holder's language, never typed as a code.
                                if (isCodedAttribute(attr)) {
                                    const selected = manualValues[attr];
                                    return (
                                        <RNView key={attr} style={acqStyles.inputContainer}>
                                            <Text style={acqStyles.inputLabel}>{label}</Text>
                                            <Pressable
                                                style={acqStyles.input}
                                                onPress={() => setPickerFor(attr)}
                                            >
                                                <Text style={selected ? acqStyles.pickerValue : acqStyles.pickerPlaceholder}>
                                                    {selected
                                                        ? (pickedLabels[attr] ?? selected)
                                                        : attr === 'locale'
                                                          ? t('connect.selectLanguage')
                                                          : t('connect.attributePlaceholder', { label: label.toLowerCase() })}
                                                </Text>
                                            </Pressable>
                                        </RNView>
                                    );
                                }
                                if (attr === 'birthdate') {
                                    return (
                                        <RNView key={attr} style={acqStyles.inputContainer}>
                                            <Text style={acqStyles.inputLabel}>{label}</Text>
                                            <BirthdateField
                                                value={manualValues[attr] ?? ''}
                                                onChange={(v) => setManualValues((prev) => ({ ...prev, [attr]: v }))}
                                                placeholder={t('connect.attributePlaceholder', { label: label.toLowerCase() })}
                                            />
                                        </RNView>
                                    );
                                }
                                return (
                                    <RNView key={attr} style={acqStyles.inputContainer}>
                                        <Text style={acqStyles.inputLabel}>{label}</Text>
                                        <TextInput
                                            style={acqStyles.input}
                                            value={manualValues[attr] ?? ''}
                                            onChangeText={(v) => setManualValues((prev) => ({ ...prev, [attr]: v }))}
                                            placeholder={
                                                attr === 'email'
                                                    ? t('connect.emailPlaceholder')
                                                    : t('connect.attributePlaceholder', { label: label.toLowerCase() })
                                            }
                                            placeholderTextColor={p.textMuted}
                                            {...attributeInputProps(attr)}
                                        />
                                    </RNView>
                                );
                            })}

                            <Pressable
                                style={[acqStyles.saveButton, !manualRequiredFilled && acqStyles.saveButtonDisabled]}
                                onPress={handleManualSave}
                                disabled={!manualRequiredFilled}
                            >
                                <Text style={acqStyles.saveButtonText}>{t('common.save')}</Text>
                            </Pressable>

                            <Pressable
                                style={acqStyles.backLink}
                                onPress={() => setMode('choose')}
                            >
                                <Text style={acqStyles.backLinkText}>{t('connect.importInstead')}</Text>
                            </Pressable>
                        </>
                    )}
                </ScrollView>

                {/* The list for a coded attribute: codes stored, names shown. */}
                <Modal
                    visible={pickerFor !== null}
                    animationType="slide"
                    transparent
                    onRequestClose={() => setPickerFor(null)}
                >
                    <Pressable style={acqStyles.pickerBackdrop} onPress={() => setPickerFor(null)}>
                        {/* The sheet swallows its own taps, so only the dim area closes it. */}
                        <Pressable style={acqStyles.pickerSheet} onPress={() => {}}>
                            <Text style={acqStyles.pickerTitle}>
                                {pickerFor === 'locale' ? t('connect.selectLanguage') : pickerFor ? attributeLabel(pickerFor) : ''}
                            </Text>
                            {pickerFor ? (
                                <ValueList
                                    attrKey={pickerFor}
                                    selected={manualValues[pickerFor]}
                                    bottomInset={insets.bottom}
                                    onSelect={(opt) => {
                                        setManualValues((prev) => ({ ...prev, [pickerFor]: opt.value }));
                                        setPickedLabels((prev) => ({ ...prev, [pickerFor]: opt.label }));
                                        setPickerFor(null);
                                    }}
                                />
                            ) : null}
                        </Pressable>
                    </Pressable>
                </Modal>

                {/* Bottom action buttons */}
                <RNView style={[acqStyles.bottomActions, { paddingBottom: Math.max(insets.bottom, 20) }]}>
                    <RNView style={styles.buttonRow}>
                        <Pressable style={styles.rejectButton} onPress={onCancel}>
                            <Text style={styles.rejectButtonText}>{t('common.cancel')}</Text>
                        </Pressable>
                        <Pressable
                            style={[styles.approveButton, requiredMissing.length > 0 && acqStyles.continueDisabled]}
                            onPress={handleContinue}
                            disabled={requiredMissing.length > 0}
                        >
                            <Text style={styles.approveButtonText}>{t('common.continue')}</Text>
                        </Pressable>
                    </RNView>
                </RNView>
            </RNView>
        </KeyboardAvoidingView>
    );
}

const makeAcqStyles = (p: Palette) => StyleSheet.create({
    container: { padding: 20, paddingTop: 80 },
    pickerValue: { fontSize: 16, color: p.textPrimary },
    pickerPlaceholder: { fontSize: 16, color: p.textMuted },
    pickerBackdrop: { flex: 1, justifyContent: 'flex-end', backgroundColor: 'rgba(0,0,0,0.4)' },
    // The list inside is cards on the screen background, as on its full-screen
    // form (routes/attribute-value.tsx), and a fixed height lets it scroll.
    pickerSheet: { backgroundColor: p.screenBg, borderTopLeftRadius: 16, borderTopRightRadius: 16, paddingTop: 16, paddingHorizontal: 16, height: '75%' },
    pickerTitle: { fontSize: 16, fontWeight: '600', textAlign: 'center', marginBottom: 12, color: p.textPrimary },
    pickerRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingVertical: 14, paddingHorizontal: 24, borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: p.border },
    pickerRowText: { fontSize: 16, color: p.textPrimary },
    iconContainer: {
        width: 72,
        height: 72,
        borderRadius: 20,
        backgroundColor: 'rgba(0,122,255,0.1)',
        alignItems: 'center',
        justifyContent: 'center',
        alignSelf: 'center',
        marginBottom: 16,
    },
    description: {
        fontSize: 15,
        color: p.textSecondary,
        textAlign: 'center',
        marginBottom: 24,
        lineHeight: 22,
    },
    bold: { fontWeight: '600', color: p.textPrimary },
    privacyNotice: {
        flexDirection: 'row',
        alignItems: 'flex-start',
        gap: 8,
        backgroundColor: p.warnBg,
        borderRadius: 10,
        padding: 12,
        marginBottom: 8,
    },
    privacyNoticeText: {
        flex: 1,
        fontSize: 13,
        color: p.warnText,
        lineHeight: 18,
    },
    privacyLink: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 6,
        marginBottom: 16,
        paddingVertical: 4,
    },
    privacyLinkText: {
        fontSize: 13,
        color: p.action,
        fontWeight: '500',
    },
    attributeList: {
        backgroundColor: p.card,
        borderRadius: 12,
        padding: 16,
        marginBottom: 24,
        gap: 12,
    },
    attributeRow: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: 10,
    },
    attributeLabel: { fontSize: 15, color: p.textPrimary, flex: 1 },
    attributeFilled: { color: p.successText },
    attributeValue: { fontSize: 13, color: p.textSecondary, maxWidth: 160 },
    sectionTitle: {
        fontSize: 14,
        fontWeight: '600',
        color: p.textSecondary,
        marginBottom: 12,
        textAlign: 'center',
    },
    providerButton: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: '#1E293B',
        borderRadius: 12,
        paddingVertical: 14,
        paddingHorizontal: 20,
        marginBottom: 10,
        gap: 10,
    },
    providerButtonText: {
        color: '#FFFFFF',
        fontSize: 16,
        fontWeight: '600',
    },
    divider: {
        flexDirection: 'row',
        alignItems: 'center',
        marginVertical: 16,
        gap: 12,
    },
    dividerLine: {
        flex: 1,
        height: StyleSheet.hairlineWidth,
        backgroundColor: p.border,
    },
    dividerText: { fontSize: 13, color: p.textMuted },
    manualButton: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'center',
        borderWidth: 1,
        borderColor: p.action,
        borderRadius: 12,
        paddingVertical: 14,
        paddingHorizontal: 20,
        gap: 8,
    },
    manualButtonText: { color: p.action, fontSize: 16, fontWeight: '600' },
    inputContainer: { marginBottom: 16 },
    inputLabel: { fontSize: 13, fontWeight: '600', color: p.textSecondary, marginBottom: 6 },
    input: {
        backgroundColor: p.card,
        borderRadius: 10,
        paddingHorizontal: 16,
        paddingVertical: 14,
        fontSize: 16,
        color: p.textPrimary,
        borderWidth: 1,
        borderColor: p.border,
    },
    saveButton: {
        backgroundColor: p.action,
        borderRadius: 12,
        paddingVertical: 14,
        alignItems: 'center',
        marginTop: 4,
    },
    saveButtonDisabled: { opacity: 0.4 },
    saveButtonText: { color: '#FFFFFF', fontSize: 16, fontWeight: '600' },
    backLink: { alignItems: 'center', paddingVertical: 16 },
    backLinkText: { fontSize: 14, color: p.action },
    readySection: {
        alignItems: 'center',
        gap: 8,
        paddingVertical: 20,
    },
    readyText: {
        fontSize: 15,
        color: p.successText,
        textAlign: 'center',
    },
    continueDisabled: { opacity: 0.4 },
    bottomActions: {
        position: 'absolute',
        bottom: 0,
        left: 0,
        right: 0,
        paddingHorizontal: 20,
        paddingTop: 16,
        backgroundColor: p.screenBg,
        borderTopWidth: StyleSheet.hairlineWidth,
        borderTopColor: p.border,
    },
});

/** The title and the Cancel/Continue bar, as the other connect screens draw them. */
const makeStyles = (p: Palette) => StyleSheet.create({
    title: { fontSize: 24, fontWeight: 'bold', textAlign: 'center', marginBottom: 8 },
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
});
