// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The spending a holder allows is the one on the approval card when they tap
 * Approve: on or off, and under the cap it shows. The real connect screen is
 * rendered; the phone, the app and privasys.id are stood in for.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({
    ActivityIndicator: 'ActivityIndicator', Alert: { alert: jest.fn() }, Modal: 'Modal', Pressable: 'Pressable',
    Platform: { OS: 'ios', select: (o: Record<string, unknown>) => o.ios }, ScrollView: 'ScrollView',
    StyleSheet: { create: (x: unknown) => x, hairlineWidth: 1, absoluteFillObject: {} }, TextInput: 'TextInput', View: 'View',
}));
jest.mock('react-native-safe-area-context', () => ({ useSafeAreaInsets: () => ({ top: 0, bottom: 0 }) }));
const mockT = (k: string) => k;
jest.mock('react-i18next', () => ({ useTranslation: () => ({ t: mockT }) }));
jest.mock('@/i18n', () => ({ i18next: { t: (k: string) => k }, currentLocale: () => 'en-GB' }));
jest.mock('expo-camera', () => ({ useCameraPermissions: () => [null, jest.fn()] }));
jest.mock('expo-clipboard', () => ({}));
jest.mock('expo-crypto', () => ({ getRandomBytes: (n: number) => new Uint8Array(n) }));
const mockParams = { payload: 'p', source: 'qr' };
const mockRouter = { push: jest.fn(), back: jest.fn(), replace: jest.fn() };
jest.mock('expo-router', () => ({ useRouter: () => mockRouter, useLocalSearchParams: () => mockParams }));
jest.mock('@react-navigation/native', () => ({ useIsFocused: () => true }));

jest.mock('@/utils/logs', () => ({ buildErrorReport: jest.fn() }));
jest.mock('@/services/error-report', () => ({ sendErrorReport: jest.fn(), ReportSendError: class extends Error {}, REPORT_INBOX: '' }));
jest.mock('@/components/connect/AttributeAcquisitionStep', () => ({ AttributeAcquisitionStep: 'AttributeAcquisitionStep' }));
jest.mock('@/components/connect/PresenceSelfieStep', () => ({ PresenceSelfieStep: 'PresenceSelfieStep' }));
jest.mock('@/components/connect/RefusedStep', () => ({ RefusedStep: 'RefusedStep' }));
jest.mock('@/components/connect/RequestFacts', () => ({ RequestFacts: 'RequestFacts' }));
jest.mock('@/components/connect/SignInStep', () => ({ SignInStep: 'SignInStep' }));
jest.mock('@/components/FirstConnectExplainer', () => ({ FirstConnectExplainer: 'FirstConnectExplainer' }));
jest.mock('@/components/AttestationView', () => ({ AttestationView: 'AttestationView' }));
jest.mock('@/components/Themed', () => ({ Text: 'Text', View: 'View', usePalette: () => ({}) }));
jest.mock('@/constants/fonts', () => ({ MONO: 'mono' }));
jest.mock('@/hooks/useExpoPushToken', () => ({ useExpoPushToken: () => 'push' }));

/** The app, as attested: known to this phone already or not. */
const mockApp = { known: false };
const mockAtt = { mrtd: 'm', tee_type: 'tdx', custom_oids: [] };
jest.mock('@/hooks/useAttestationStep', () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { useCallback, useState } = require('react');
    const NOT_ATTESTED = { result: null, target: null, verified: false };
    return {
        NOT_ATTESTED,
        useAttestationStep: () => {
            const [attested, setAttested] = useState(NOT_ATTESTED);
            const attest = useCallback(async (_p: unknown, target: string) => {
                // The check goes over the network: the screen has drawn the request by then.
                await new Promise((r) => setTimeout(r, 5));
                const next = { result: mockAtt, target, verified: true };
                setAttested(next);
                return { kind: 'verified', attested: next, cachedMatch: mockApp.known, trustedApp: mockApp.known ? {} : undefined };
            }, []);
            const nothing = useCallback(() => undefined, []);
            return { attested, attestationChanged: false, attest, reset: nothing, markNonEnclave: nothing, dependencyItems: [] };
        },
    };
});
jest.mock('@/services/app-attest', () => ({ getAttestationServerToken: jest.fn() }));
jest.mock('@/services/attestation', () => ({ inspectAttestation: jest.fn(), attestEnclave: jest.fn(), hasGpu: () => false, isAttestableHost: () => true }));
jest.mock('@/services/release-provenance', () => ({ appIdFromOids: () => 'app-id' }));
jest.mock('@/services/dependency-consent', () => ({ recordDeclaredDependencies: jest.fn() }));
jest.mock('@/services/store-listing', () => ({ fetchStoreListing: async () => null }));
jest.mock('@/services/biometrics', () => ({ freshBiometric: async () => true }));
jest.mock('@/services/attribute-approval-api', () => ({}));
jest.mock('@/services/identities', () => ({
    IDP_HOST: 'privasys.id', handleForNewCredential: async () => null, isRecoveryRequired: () => false,
    protectIdentity: async () => undefined, enrolIdentity: jest.fn(), serverIdOf: () => 'u', syncIdentityIndex: async () => undefined,
}));
const CREDENTIAL = { credentialId: 'c', keyAlias: 'alias', rpId: 'app.example', userHandle: 'u' };
const mockHeld = { credential: null as null | object };
jest.mock('@/services/notified-sign-in-state', () => ({ credentialForSignIn: () => mockHeld.credential, notifiedIdentity: () => null }));
jest.mock('@/services/encauth', () => ({ issueEncAuthForSignIn: async () => ({ sid: 'sid-sid-sid' }), NotThisSession: class extends Error {} }));
const mockGrant = jest.fn(async (..._a: unknown[]) => ({ cap: 0 }));
jest.mock('@/services/spend-api', () => ({
    ...jest.requireActual('@/services/spend-api'),
    grantSpendConsent: (...a: unknown[]) => mockGrant(...a),
}));
const mockBind = jest.fn(async (..._a: unknown[]) => ({ ledgerHandle: 'h', walletSig: 's' }));
jest.mock('@/services/spend-binding', () => ({ bindSpendConsent: (...a: unknown[]) => mockBind(...a) }));
const mockCeremony = { sessionToken: 'session', userId: 'u', credentialId: 'c', sessionRelay: { encPub: 'e', sessionId: 's' } };
const mockRegister = jest.fn(async (..._a: unknown[]) => mockCeremony);
const mockAuthenticate = jest.fn(async (..._a: unknown[]) => mockCeremony);
jest.mock('@/services/fido2', () => ({
    register: (...a: unknown[]) => mockRegister(...a),
    authenticate: (...a: unknown[]) => mockAuthenticate(...a),
    bootstrapHost: async () => ({ encPub: 'e', sessionId: 's' }),
    coveredByConfirmation: (f: () => Promise<unknown>) => f(),
}));
jest.mock('@/services/sign-in-disclosure', () => ({ resolveRequestedAttributes: async () => ({}) }));
jest.mock('@/services/sign-in-attributes', () => ({
    buildConsentPlan: () => [], defaultConsentSelection: () => new Set(), getMissingAttributes: () => [],
    getRequiredMissing: () => [], presenceOutcome: () => 'none', PRESENCE_KEY: 'holder_present',
}));
jest.mock('@/services/sign-in-consent', () => ({
    answerSignInScreen: () => new Set(), commitSignInConsent: () => new Set(), rememberedConsent: () => new Set(),
}));
jest.mock('@/services/sign-in-presentation', () => ({ chosenClaimValues: () => ({}), preparePresentation: jest.fn(), sendPresentation: jest.fn() }));
jest.mock('@/services/attributes', () => ({ attributeLabel: (k: string) => k, profileName: () => '', selfAssertedValue: () => undefined }));
jest.mock('../../modules/native-keys/src/signing-window', () => ({ signsSilently: () => false }));
const mockRequest = { now: {} as Record<string, unknown> };
jest.mock('@/services/sign-in-payload', () => ({ readSignInPayload: () => mockRequest.now }));
jest.mock('@/services/sign-in-request', () => ({
    RequestRefused: class extends Error {},
    resolveSignIn: async (q: unknown) => q,
    voucherCardNeeded: (q: { mode?: string; spend?: object }) => q.mode === 'voucher-only' && !!q.spend,
}));
/** The relay to the browser: what a finished sign-in does, without the wire. */
jest.mock('@/services/sign-in-finish', () => ({
    finishSignIn: async (f: { grantSpend: () => void }) => {
        f.grantSpend();
        return { relayed: true, attributes: {} };
    },
    recordCeremonyTrace: jest.fn(),
    warmWalletAttestation: jest.fn(),
}));
jest.mock('@/stores/app-lock', () => ({ whenUnlocked: async () => undefined }));
function mockStore(state: object) {
    return Object.assign((f?: (s: object) => unknown) => (f ? f(state) : state), { getState: () => state });
}
jest.mock('@/stores/auth', () => ({ useAuthStore: mockStore({ credentials: [], getCredentialForRp: () => undefined, setUnlocked: jest.fn() }) }));
jest.mock('@/stores/profile', () => ({ useProfileStore: mockStore({ profile: null }) }));
jest.mock('@/stores/notice', () => ({ notify: jest.fn() }));
jest.mock('@/stores/pendingSignIns', () => ({ usePendingSignInsStore: mockStore({}) }));
jest.mock('@/stores/settings', () => ({
    useSettingsStore: mockStore({ gracePeriodSec: 30, verificationMode: 'deterministic', seenFirstConnect: true, setSeenFirstConnect: jest.fn() }),
}));
jest.mock('@/stores/trusted-apps', () => ({ useTrustedAppsStore: mockStore({ apps: [{}], addOrUpdate: jest.fn(), getApp: () => undefined }) }));

import { createElement } from 'react';
import { act, create, type ReactTestRenderer } from 'react-test-renderer';

import ConnectScreen from '../routes/connect';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const GBP = 1_000_000;
let screen: ReactTestRenderer;
const settle = () => act(async () => { for (let i = 0; i < 60; i++) await Promise.resolve(); });
const cards = () => screen.root.findAll((n) => (n.type as unknown) === 'AttestationView');
const card = () => cards()[0].props;
const open = async (request: object) => {
    mockRequest.now = request as Record<string, unknown>;
    await act(async () => { screen = create(createElement(ConnectScreen)); });
    await act(async () => void (await new Promise((r) => setTimeout(r, 20))));
    await settle();
};
const turnOff = () => act(async () => card().spend.onToggle());
const lower = async (steps: number) => { for (let i = 0; i < steps; i++) await act(async () => card().spend.onStep(-1)); };
const approve = async () => { await act(async () => void card().onApprove()); await settle(); };
/** What was recorded with privasys.id, and signed for: [app, cap]. */
const recorded = () => mockGrant.mock.calls.map((c) => [c[1], c[2]]);
const signed = () => mockBind.mock.calls.map((c) => [c[1], c[2]]);

const COMMON = {
    rpId: 'app.example', origin: 'app.example', appHost: 'app.example', clientId: 'client', sdkPub: 'pub',
    sessionId: 's', appName: 'App', spend: { cap: 5 * GBP },
};
const VOUCHER = { ...COMMON, mode: 'voucher-only', sid: 'sid' };
const SIGN_IN = { ...COMMON, mode: 'session-relay' };

beforeEach(() => {
    jest.clearAllMocks();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    mockApp.known = false;
    mockHeld.credential = null;
});
afterEach(async () => {
    await act(async () => screen.unmount());
    jest.restoreAllMocks();
});

describe.each([
    ['a card that approves an app for a session already open', VOUCHER, true],
    ['a first sign-in', SIGN_IN, false],
])('%s', (_name, request, held) => {
    beforeEach(() => { mockHeld.credential = held ? CREDENTIAL : null; });
    const ran = () => (held ? mockAuthenticate : mockRegister).mock.calls.length;

    it('left as shown, records the cap shown', async () => {
        await open(request);
        expect(card().spend).toMatchObject({ enabled: true, cap: 5 * GBP });
        await approve();
        expect(ran()).toBe(1);
        expect(recorded()).toEqual([['app-id', 5 * GBP]]);
        expect(signed()).toEqual(recorded());
    });
    it('opens at the default when the app asks for a cap of 0, and records it', async () => {
        await open({ ...request, spend: { cap: 0 } });
        expect(card().spend).toMatchObject({ enabled: true, cap: 5 * GBP });
        await approve();
        expect(recorded()).toEqual([['app-id', 5 * GBP]]);
        expect(signed()).toEqual(recorded());
    });
    it('switched off, records nothing, and the app is still approved', async () => {
        await open(request);
        await turnOff();
        expect(card().spend.enabled).toBe(false);
        await approve();
        expect(ran()).toBe(1);
        expect(recorded()).toEqual([]);
        expect(signed()).toEqual([]);
    });
    it('with the cap lowered, records the lower cap', async () => {
        await open(request);
        await lower(3);
        expect(card().spend.cap).toBe(2 * GBP);
        await approve();
        expect(recorded()).toEqual([['app-id', 2 * GBP]]);
        expect(signed()).toEqual(recorded());
    });
    it('switched off and on again with another cap, records that cap', async () => {
        await open(request);
        await turnOff();
        await act(async () => card().spend.onToggle());
        await act(async () => card().spend.onStep(1));
        await approve();
        expect(recorded()).toEqual([['app-id', 6 * GBP]]);
    });
});

describe('an app this phone already knows, with a passkey', () => {
    beforeEach(() => { mockApp.known = true; mockHeld.credential = CREDENTIAL; });

    it('a sign-in shows no card, and records no consent', async () => {
        await open(SIGN_IN);
        expect(cards()).toHaveLength(0);
        expect(mockAuthenticate).toHaveBeenCalledTimes(1);
        expect(recorded()).toEqual([]);
        expect(signed()).toEqual([]);
    });
    it('the request to spend that follows has its own card, each time it comes', async () => {
        for (const cap of [5, 4]) {
            mockGrant.mockClear();
            await open({ ...VOUCHER, spend: { cap: cap * GBP } });
            expect(card().spend).toMatchObject({ enabled: true, cap: cap * GBP });
            expect(recorded()).toEqual([]);
            await approve();
            expect(recorded()).toEqual([['app-id', cap * GBP]]);
            if (cap === 5) await act(async () => screen.unmount());
        }
    });
});
