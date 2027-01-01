// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A link can deliver another request to a screen that is already open: the
 * router then changes its params in place and keeps the component. Nothing
 * the holder typed, and nothing learned, for one request may reach the next.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
const mockAlert = jest.fn();
jest.mock('react-native', () => ({
    ActivityIndicator: 'ActivityIndicator',
    Alert: { alert: (...a: unknown[]) => mockAlert(...a) },
    KeyboardAvoidingView: 'KeyboardAvoidingView',
    Linking: {},
    Modal: 'Modal',
    Platform: { OS: 'ios', select: (o: Record<string, unknown>) => o.ios },
    Pressable: 'Pressable',
    RefreshControl: 'RefreshControl',
    ScrollView: 'ScrollView',
    StyleSheet: { create: (x: unknown) => x, hairlineWidth: 1 },
    TextInput: 'TextInput',
    View: 'View',
}));
jest.mock('react-native-safe-area-context', () => ({ useSafeAreaInsets: () => ({ top: 0, bottom: 0 }) }));
const mockT = (k: string | string[]) => (Array.isArray(k) ? k[0] : k);
jest.mock('react-i18next', () => ({ useTranslation: () => ({ t: mockT }) }));
jest.mock('@/i18n', () => ({ i18next: { t: (k: string) => k }, currentLocale: () => 'en-GB' }));

/** The router: the params of the open screen, and whether it is in front. */
const mockRoute = { params: {} as Record<string, string>, focused: true };
const mockRouter = { push: jest.fn(), back: jest.fn(), replace: jest.fn(), canGoBack: () => true };
jest.mock('expo-router', () => ({ useRouter: () => mockRouter, useLocalSearchParams: () => mockRoute.params }));
jest.mock('@react-navigation/native', () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { useEffect } = require('react');
    return { useIsFocused: () => mockRoute.focused, useFocusEffect: (f: () => void) => useEffect(f, [f]) };
});

jest.mock('@/components/SetupForm', () => ({ SetupForm: 'SetupForm' }));
jest.mock('@/components/SubPageHeader', () => ({ SubPageHeader: 'SubPageHeader' }));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({}) }));
jest.mock('@/components/task-styles', () => ({ taskStyles: () => ({}) }));
jest.mock('@/constants/fonts', () => ({ MONO: 'mono' }));
jest.mock('@/services/attestation', () => ({
    inspectAttestation: async (host: string) => ({ custom_oids: host }),
    isAttestableHost: () => true,
}));
jest.mock('@/services/release-provenance', () => ({ appIdFromOids: (host: string) => `id-of-${host}` }));
jest.mock('@/services/app-resolve', () => ({
    attestationMatchesResolution: () => true,
    resolveApp: async (id: string, host?: string) =>
        id === 'service' ? { app_id: `service-of-${host}`, display_name: 'Service', hostname: 'service.example' }
            : id === 'itself' ? { app_id: `ID-OF-${host}`, display_name: 'Itself', hostname: host } : null,
}));
const mockPending = new Map<string, () => Promise<unknown>>();
const mockMint = jest.fn();
const mockRevoke = jest.fn(async (..._a: unknown[]) => undefined);
const mockDeliver = jest.fn(async (_o: Record<string, unknown>) => undefined);
jest.mock('@/services/capabilities', () => ({
    CapabilityError: class extends Error {},
    createCapability: (a: unknown) => mockMint(a),
    declaredConnection: () => ({}),
    deliverCapabilityOutcome: (o: Record<string, unknown>) => mockDeliver(o),
    expiryFor: () => 0,
    fetchPendingCapability: (host: string) => mockPending.get(host)!(),
    isProviderRefusal: (e: Error) => e.message === 'provider refused',
    isStaleTenantKey: () => false,
    revokeCapability: (...a: unknown[]) => mockRevoke(...a),
}));
jest.mock('@/services/setup-oauth', () => ({ runSetupOAuth: jest.fn(), SetupOAuthError: class extends Error {} }));
jest.mock('@/services/drive', () => ({ rearmTenantKeyAt: jest.fn() }));
jest.mock('@/services/grants-index', () => ({ syncGrantsIndex: jest.fn() }));
jest.mock('@/services/holder-folder', () => ({ holderFolderKeyB64: jest.fn() }));
let mockKept: object[] = [];
const mockKeep = jest.fn(async (_k: Record<string, unknown>) => undefined);
jest.mock('@/services/setup-keep', () => ({
    keepSetup: (k: Record<string, unknown>) => mockKeep(k),
    keptSetups: async () => mockKept,
    nonSecretAnswers: () => ({}),
    resupplyPayload: (k: { answers: object }) => k.answers,
}));
const mockRecord = jest.fn();
jest.mock('@/stores/capabilities', () => ({ useCapabilitiesStore: { getState: () => ({ record: mockRecord }) } }));
const mockDismiss = jest.fn(async (_nonce: string) => undefined);
jest.mock('@/stores/capability-asks', () => ({ useCapabilityAsksStore: { getState: () => ({ dismiss: mockDismiss }) } }));
jest.mock('@/stores/consent', () => ({ useConsentStore: { getState: () => ({ getRecordsForApp: () => [] }) } }));
jest.mock('@/stores/notice', () => ({ notify: jest.fn() }));
jest.mock('@/stores/profile', () => {
    const state = { profile: null };
    return { useProfileStore: Object.assign((f: (s: object) => unknown) => f(state), { getState: () => state }) };
});
jest.mock('@/services/attributes', () => ({ ATTRIBUTE_MAP: {}, attributeLabel: (k: string) => k, primaryEmail: () => undefined }));

import { createElement } from 'react';
import { act, create, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';

import CapabilityRequestScreen from '../routes/capability-request';
import { useLeaveWhenShown } from '../hooks/useLeaveWhenShown';
import { resetChainOutcomes, takeChainOutcome } from '../utils/capability-chain';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const SECRET = 'typed-for-A';
const form = (name: string) => ({
    message: `needs ${name}`,
    fields: [{ name, kind: 'secret', title: name, required: true }],
    prerequisites: [],
});
const ask = (setup?: object) => async () => ({
    nonce: 'n',
    binding_pubkey: 'k',
    resource_app: 'service',
    capability: { kind: 'mail.mailbox', permissions: ['read'], resource_label: 'x', options: {} },
    setup,
});
const A = { app_host: 'a.example', nonce: 'nonce-a' };
const B = { app_host: 'b.example', nonce: 'nonce-b' };

let screen: ReactTestRenderer;
const settle = () => act(async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); });
const open = async (params: Record<string, string>) => {
    mockRoute.params = params;
    await act(async () => { screen = create(createElement(CapabilityRequestScreen)); });
    await settle();
};
/** What a link does to a screen already open. */
const navigate = async (params: Record<string, string>) => {
    mockRoute.params = params;
    await act(async () => screen.update(createElement(CapabilityRequestScreen)));
    await settle();
};
const forms = () => screen.root.findAll((n) => (n.type as unknown) === 'SetupForm');
const type = (name: string, value: string) => act(async () => forms()[0].props.onChange(name, value));
const labelled = (n: ReactTestInstance | string, keys: string[]): boolean =>
    typeof n === 'string' ? keys.includes(n) : n.children.some((c) => labelled(c, keys));
const buttons = (...keys: string[]) =>
    screen.root.findAll((n) => (n.type as unknown) === 'Pressable' && labelled(n, keys));
const APPROVE = ['capability.approve', 'capability.setup.connectAccount'];
const approve = async () => {
    const [b] = buttons(...APPROVE);
    await act(async () => void b.props.onPress());
    await settle();
};
const granted = { status: 'granted', granted: { capability_id: 'c' } };

beforeEach(async () => {
    jest.clearAllMocks();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    resetChainOutcomes();
    mockRoute.focused = true;
    mockKept = [];
    mockRevoke.mockReset().mockResolvedValue(undefined);
    mockMint.mockReset().mockResolvedValue(granted);
    mockPending.clear();
    mockPending.set('a.example', ask(form('password')));
    mockPending.set('b.example', ask());
});
afterEach(async () => {
    await act(async () => screen.unmount());
    jest.restoreAllMocks();
});

describe('a capability request on a screen already open', () => {
    it('sends what was typed to the service it was typed for', async () => {
        await open(A);
        await type('password', SECRET);
        await approve();
        expect(mockMint.mock.calls[0][0]).toMatchObject({ subjectAppId: 'id-of-a.example', setup: { password: SECRET } });
        expect(mockKeep).toHaveBeenCalledTimes(1);
        expect(mockRouter.back).toHaveBeenCalledTimes(1);
    });

    it('sends nothing typed for the last one when the next needs no form', async () => {
        await open(A);
        await type('password', SECRET);
        await navigate(B);
        expect(forms()).toHaveLength(0);
        await approve();
        expect(mockMint).toHaveBeenCalledTimes(1);
        expect(mockMint.mock.calls[0][0]).toMatchObject({ subjectAppId: 'id-of-b.example', setup: undefined });
        expect(JSON.stringify(mockMint.mock.calls)).not.toContain(SECRET);
        expect(JSON.stringify(mockDeliver.mock.calls)).not.toContain(SECRET);
        expect(mockKeep).not.toHaveBeenCalled();
        expect(mockRecord.mock.calls[0][0]).toMatchObject({ appId: 'id-of-b.example', setupProvided: false });
    });

    it.each([['the same field', 'password'], ['another field', 'token']])('starts the next form empty (%s)', async (_n, field) => {
        mockPending.set('b.example', ask(form(field)));
        await open(A);
        await type('password', SECRET);
        await navigate(B);
        expect(JSON.stringify(forms()[0].props.answers)).not.toContain(SECRET);
        await type(field, 'typed-for-B');
        await approve();
        expect(mockMint.mock.calls[0][0].setup).toEqual({ [field]: 'typed-for-B' });
        expect(mockKeep.mock.calls[0][0]).toMatchObject({ serviceAppId: 'service-of-b.example', answers: { [field]: 'typed-for-B' } });
    });

    it('sends nothing answered in an earlier step of the last one', async () => {
        mockMint.mockResolvedValueOnce({ status: 'incomplete', requirement: form('server') });
        await open(A);
        await type('password', SECRET);
        await approve();
        expect(forms()[0].props.fields[0].name).toBe('server');
        mockPending.set('b.example', ask(form('token')));
        await navigate(B);
        await type('token', 'typed-for-B');
        await approve();
        expect(mockMint.mock.calls[1][0].setup).toEqual({ token: 'typed-for-B' });
        expect(mockKeep.mock.calls[0][0]).toMatchObject({ secrets: ['token'], secretLabels: ['token'] });
    });

    it('shows nothing of the last one, and nothing to approve, while the next loads', async () => {
        await open(A);
        await type('password', SECRET);
        mockPending.set('b.example', () => new Promise(() => undefined));
        await navigate(B);
        expect(forms()).toHaveLength(0);
        expect(buttons(...APPROVE)).toHaveLength(0);
    });

    it.each([
        ['same app, new nonce', { ...A, nonce: 'nonce-a2' }],
        ['same nonce, other app', { ...B, nonce: A.nonce }],
        ['same request, as a prerequisite', { ...A, chain: '1' }],
    ])('starts again for %s', async (_n, next) => {
        await open(A);
        await type('password', SECRET);
        await navigate(next);
        for (const f of forms()) expect(JSON.stringify(f.props.answers)).not.toContain(SECRET);
    });

    it('an approval under way finishes for its own request and leaves the next alone', async () => {
        let finish: (v: unknown) => void = () => undefined;
        mockMint.mockImplementationOnce(() => new Promise((r) => (finish = r)));
        await open(A);
        await type('password', SECRET);
        await approve();
        await navigate(B);
        await act(async () => finish(granted));
        await settle();
        expect(mockKeep.mock.calls[0][0]).toMatchObject({ serviceAppId: 'service-of-a.example' });
        expect(mockRecord.mock.calls[0][0]).toMatchObject({ appId: 'id-of-a.example' });
        expect(mockDismiss.mock.calls).toEqual([['nonce-a']]);
        expect(mockDeliver.mock.calls[0][0]).toMatchObject({ appHost: 'a.example', nonce: 'nonce-a' });
        // B is still on screen, still to be answered, with no form.
        expect(mockRouter.back).not.toHaveBeenCalled();
        expect(mockRouter.replace).not.toHaveBeenCalled();
        expect(buttons(...APPROVE)).toHaveLength(1);
        expect(forms()).toHaveLength(0);
    });

    it.each(['a question', 'a failure'])('%s for the last one is not shown on the next', async (what) => {
        let finish: (v: unknown) => void = () => undefined;
        let fail: (e: Error) => void = () => undefined;
        mockMint.mockImplementationOnce(() => new Promise((r, x) => ((finish = r), (fail = x))));
        await open(A);
        await type('password', SECRET);
        await approve();
        await navigate(B);
        await act(async () =>
            what === 'a question' ? finish({ status: 'incomplete', requirement: form('server') }) : fail(new Error('no')),
        );
        await settle();
        expect(forms()).toHaveLength(0);
        expect(mockAlert).not.toHaveBeenCalled();
        expect(mockRouter.back).not.toHaveBeenCalled();
    });

    it('a prerequisite still reports its decision and goes back', async () => {
        await open({ ...B, chain: '1' });
        await approve();
        expect(takeChainOutcome('nonce-b')).toBe('approved');
        expect(mockRouter.back).toHaveBeenCalledTimes(1);
    });
});

describe('an account other than the saved one', () => {
    const SAVED = { user: 'saved@example.org', kept: { refresh_token: 'saved-token' } };
    const OTHER = { other: true };
    const useOther = async () => {
        await act(async () => void buttons('capability.setup.useOther')[0].props.onPress());
        await settle();
    };
    const setups = () => mockMint.mock.calls.map((c) => c[0].setup);
    beforeEach(() => {
        mockKept = [{ account: SAVED.user, label: SAVED.user, answers: SAVED, secrets: [], keptAt: 1 }];
    });

    it('sends the saved details on Approve when they are left as they are', async () => {
        await open(B);
        await approve();
        expect(setups()).toEqual([SAVED]);
    });

    it('draws the form of the service at once, and sends only what is typed into it', async () => {
        mockMint.mockResolvedValueOnce({ status: 'incomplete', requirement: form('user') });
        await open(B);
        await useOther();
        expect(forms()).toHaveLength(1);
        expect(buttons('capability.setup.useOther')).toHaveLength(0);
        expect(mockRecord).not.toHaveBeenCalled();
        await type('user', 'other@example.org');
        await approve();
        expect(setups()).toEqual([OTHER, { user: 'other@example.org' }]);
        expect(mockKeep.mock.calls[0][0]).toMatchObject({ answers: { user: 'other@example.org' } });
    });

    it('offers nothing to approve while the form is on its way', async () => {
        mockMint.mockImplementationOnce(() => new Promise(() => undefined));
        await open(B);
        await useOther();
        expect(buttons(...APPROVE)).toHaveLength(0);
    });

    it('keeps the saved details on screen when the form cannot be had', async () => {
        mockMint.mockRejectedValueOnce(new Error('no signal'));
        await open(B);
        await useOther();
        expect(mockAlert).toHaveBeenCalledWith('capability.failedTitle', 'no signal');
        expect(buttons('capability.setup.useOther')).toHaveLength(1);
        expect(mockRecord).not.toHaveBeenCalled();
    });

    it('never approves with no answers, even when the form has nothing to fill in', async () => {
        const empty = { status: 'incomplete', requirement: { message: 'not here', fields: [], prerequisites: [] } };
        mockMint.mockResolvedValue(empty);
        await open(B);
        await useOther();
        await approve();
        expect(setups()).toEqual([OTHER, OTHER]);
    });

    it('takes back a grant the service made instead of asking', async () => {
        await open(B);
        await useOther();
        expect(mockRevoke).toHaveBeenCalledWith('service.example', 'c', undefined);
        expect(mockAlert).toHaveBeenCalledTimes(1);
        expect(mockRecord).not.toHaveBeenCalled();
        expect(mockDeliver).not.toHaveBeenCalled();
    });

    it('lists that grant under Access when it cannot be taken back', async () => {
        mockRevoke.mockRejectedValueOnce(new Error('no signal'));
        await open(B);
        await useOther();
        expect(mockRecord.mock.calls[0][0]).toMatchObject({ decision: 'approved', capabilityId: 'c' });
        expect(mockDeliver).not.toHaveBeenCalled();
    });

    it('still counts a secret given in an earlier step when the last step has none', async () => {
        const server = { message: 'where', fields: [{ name: 'host', kind: 'text', title: 'host', required: true }], prerequisites: [] };
        mockMint
            .mockResolvedValueOnce({ status: 'incomplete', requirement: form('password') })
            .mockResolvedValueOnce({ status: 'incomplete', requirement: server });
        await open(B);
        await useOther();
        await type('password', 'new');
        await approve();
        await type('host', 'imap.example.org');
        await approve();
        expect(setups()).toEqual([OTHER, { password: 'new' }, { password: 'new', host: 'imap.example.org' }]);
        expect(mockKeep.mock.calls[0][0]).toMatchObject({
            answers: { password: 'new', host: 'imap.example.org' },
            secrets: ['password'],
        });
    });

    it('asks for the form, never for whatever is held, when the saved details are refused', async () => {
        mockMint
            .mockRejectedValueOnce(new Error('provider refused'))
            .mockResolvedValueOnce({ status: 'incomplete', requirement: form('password') });
        await open(B);
        await approve();
        expect(setups()).toEqual([SAVED, OTHER]);
        expect(forms()).toHaveLength(1);
        expect(mockRecord).not.toHaveBeenCalled();
    });
});

describe('leaving', () => {
    it('waits until the screen is in front again, then leaves once', async () => {
        const go = jest.fn();
        let leave: () => void = () => undefined;
        const Probe = () => {
            leave = useLeaveWhenShown(go);
            return null;
        };
        mockRoute.focused = false;
        await act(async () => { screen = create(createElement(Probe)); });
        await act(async () => leave());
        expect(go).not.toHaveBeenCalled();
        mockRoute.focused = true;
        await act(async () => screen.update(createElement(Probe)));
        expect(go).toHaveBeenCalledTimes(1);
        await act(async () => screen.update(createElement(Probe)));
        expect(go).toHaveBeenCalledTimes(1);
    });
});

it('the note under a form says whether one app or two are involved', async () => {
    const note = () => ['privacyNote', 'privacyNoteSame'].map(
        (k) => screen.root.findAll((n) => (n.type as unknown) === 'Text' && labelled(n, [`capability.setup.${k}`])).length,
    );
    mockPending.set(A.app_host, ask(form('a')));
    await open(A);
    expect([forms().length, ...note()]).toEqual([1, 1, 0]);
    mockPending.set(A.app_host, async () => ({ ...(await ask(form('a'))()), resource_app: 'itself' }));
    await open(A);
    expect([forms().length, ...note()]).toEqual([1, 0, 1]);
});
