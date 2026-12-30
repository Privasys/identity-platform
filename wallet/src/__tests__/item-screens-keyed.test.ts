// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The other screens that show one item named by their params: with new params
 * on the same component, each starts again with nothing of the last item. A
 * screen that loses its key fails here.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({
    ActivityIndicator: 'ActivityIndicator',
    Alert: { alert: jest.fn() },
    KeyboardAvoidingView: 'KeyboardAvoidingView',
    Modal: 'Modal',
    Platform: { OS: 'ios', select: (o: Record<string, unknown>) => o.ios },
    Pressable: 'Pressable',
    ScrollView: 'ScrollView',
    StyleSheet: { create: (x: unknown) => x, hairlineWidth: 1 },
    TextInput: 'TextInput',
    View: 'View',
}));
jest.mock('react-native-safe-area-context', () => ({ useSafeAreaInsets: () => ({ top: 0, bottom: 0 }) }));
const mockT = (k: string | string[]) => (Array.isArray(k) ? k[0] : k);
jest.mock('react-i18next', () => ({ useTranslation: () => ({ t: mockT }) }));
const mockRoute = { params: {} as Record<string, string> };
const mockRouter = { push: jest.fn(), back: jest.fn(), replace: jest.fn(), canGoBack: () => true };
jest.mock('expo-router', () => ({ useRouter: () => mockRouter, useLocalSearchParams: () => mockRoute.params }));
jest.mock('@react-navigation/native', () => ({ useIsFocused: () => true }));

jest.mock('@/components/AttestationView', () => ({ AttestationView: 'AttestationView' }));
jest.mock('@/components/SubPageHeader', () => ({ SubPageHeader: 'SubPageHeader' }));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({}) }));
jest.mock('@/components/task-styles', () => ({ taskStyles: () => ({}) }));
jest.mock('@/constants/fonts', () => ({ MONO: 'mono' }));
jest.mock('@/stores/notice', () => ({ notify: jest.fn(), useNoticeStore: { getState: () => ({ markFresh: jest.fn() }) } }));

// access-grant
const mockRevoke = jest.fn(async (_r: unknown, _host: string) => undefined);
const mockList = jest.fn();
jest.mock('@/services/access-revoke', () => ({ revokeRecord: (r: unknown, h: string) => mockRevoke(r, h) }));
jest.mock('@/services/app-resolve', () => ({ resolveApp: async (id: string) => ({ hostname: `${id}.example` }) }));
jest.mock('@/services/capabilities', () => ({
    isFolderBusy: () => false,
    listCapabilities: (host: string) => mockList(host),
    serviceUrlHost: (u: string) => u,
}));
jest.mock('@/services/grants-index', () => ({ syncGrantsIndex: jest.fn() }));
const mockRecords = ['one', 'two'].map((k) => ({
    key: k, appId: `app-${k}`, appName: k, resourceAppId: `service-${k}`, capabilityId: `cap-${k}`,
    kind: 'files.links', permissions: ['read'], resourceLabel: k, grantedAt: 1,
}));
jest.mock('@/stores/capabilities', () => ({
    capabilityKey: (r: { key: string }) => r.key,
    useCapabilitiesStore: Object.assign(
        (f: (s: object) => unknown) => f({ records: mockRecords, markChecked: mockMark }),
        { getState: () => ({ records: mockRecords }) },
    ),
}));
const mockMark = jest.fn();
jest.mock('@/utils/access-rows', () => ({ groupOf: () => 'data', isLive: () => true }));

// approval, app-form: only their own state is in question here.
jest.mock('@/hooks/useAnswerable', () => ({
    useAnswerable: ({ id }: { id: string }) => {
        const app = `app-${id}`;
        return {
            message: { id }, app, phase: { kind: 'ready' }, source: { host: `${id}.example` },
            item: { title: id, lines: [], blocks: [], actions: [], assurance: 'device' },
        };
    },
}));
jest.mock('@/services/app-form-answer', () => ({ removedWhenRefused: () => false, answerForm: jest.fn(), confirmFormSource: jest.fn() }));
jest.mock('@/services/app-form', () => ({ isDeclining: () => false }));
jest.mock('@/services/approval-answer', () => ({ answerApproval: jest.fn(), confirmApprovalSource: jest.fn() }));

// account/delete/confirm
const mockConfirm = jest.fn();
jest.mock('@/services/account-deletion', () => ({
    confirmDeletion: (r: string) => mockConfirm(r),
    deletionDate: () => 'date',
    DeletionError: class extends Error {},
}));

// verify-email
jest.mock('@/services/email-verification', () => ({
    sendEmailCode: async () => ({ codeLength: 6, resendAfter: 0 }),
    confirmEmailCode: jest.fn(),
    EmailVerifyError: class extends Error {},
}));
jest.mock('@/services/attribute-proofs', () => ({ thisDeviceBinding: jest.fn() }));
jest.mock('@/stores/profile', () => ({ useProfileStore: { getState: () => ({}) } }));

import { createElement, type ComponentType } from 'react';
import { Alert } from 'react-native';
import { act, create, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';

import AccessGrantScreen from '../routes/access-grant';
import AppFormScreen from '../routes/app-form';
import ApprovalScreen from '../routes/approval';
import ConfirmAccountDeletion from '../routes/account/delete/confirm';
import VerifyEmailScreen from '../routes/verify-email';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let screen: ReactTestRenderer;
let Screen: ComponentType;
const settle = () => act(async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); });
const open = async (C: ComponentType, params: Record<string, string>) => {
    Screen = C;
    mockRoute.params = params;
    await act(async () => { screen = create(createElement(C)); });
    await settle();
};
const navigate = async (params: Record<string, string>) => {
    mockRoute.params = params;
    await act(async () => screen.update(createElement(Screen)));
    await settle();
};
const all = (type: string) => screen.root.findAll((n) => (n.type as unknown) === type);
const labelled = (n: ReactTestInstance | string, key: string): boolean =>
    typeof n === 'string' ? n === key : n.children.some((c) => labelled(c, key));
const button = (key: string) => all('Pressable').find((n) => labelled(n, key) || n.props.testID === key);
const press = async (key: string) => {
    await act(async () => void button(key)!.props.onPress());
    await settle();
};

beforeEach(() => jest.clearAllMocks());
afterEach(() => act(async () => screen.unmount()));

it('access-grant: a grant is ended at its own service, never the last one\'s', async () => {
    mockList.mockImplementation(async (host: string) => {
        if (host === 'service-two.example') return new Promise(() => undefined);
        return [{ capability_id: 'cap-one' }];
    });
    await open(AccessGrantScreen, { key: 'one' });
    expect(button('access.remove')).toBeDefined();
    await navigate({ key: 'two' });
    // Its own service has not answered: nothing to press yet.
    expect(button('access.remove')).toBeUndefined();
});

it('access-grant: a late answer for the last grant changes nothing on the next', async () => {
    let late: (v: unknown) => void = () => undefined;
    mockList.mockImplementation(async (host: string) =>
        host === 'service-one.example' ? new Promise((r) => (late = r)) : [{ capability_id: 'cap-two' }],
    );
    await open(AccessGrantScreen, { key: 'one' });
    await navigate({ key: 'two' });
    await act(async () => late([]));
    await settle();
    await press('access.remove');
    const choices = (Alert.alert as jest.Mock).mock.calls[0][2] as { onPress?: () => Promise<void> }[];
    await act(async () => choices[1].onPress!());
    expect(mockRevoke).toHaveBeenCalledWith(expect.objectContaining({ key: 'two' }), 'service-two.example');
});

it.each([
    ['approval', ApprovalScreen, 'approval-verified-host'],
    ['app-form', AppFormScreen, 'app-form-verified-host'],
])('%s: the review of one app is not left open over the next', async (_n, C, host) => {
    const reviewing = () => all('Modal').some((m) => m.props.visible !== false);
    await open(C, { id: 'm1' });
    expect(reviewing()).toBe(false);
    await press(host);
    expect(reviewing()).toBe(true);
    await navigate({ id: 'm2' });
    expect(reviewing()).toBe(false);
});

it('account/delete/confirm: the outcome of one request is not shown for the next', async () => {
    mockConfirm.mockRejectedValueOnce(new Error('no'));
    await open(ConfirmAccountDeletion, { r: 'r1' });
    await press('common.continue');
    expect(button('common.continue')).toBeUndefined();
    await navigate({ r: 'r2' });
    mockConfirm.mockResolvedValueOnce('2027-01-06T10:00:00Z');
    await press('common.continue');
    expect(mockConfirm.mock.calls).toEqual([['r1'], ['r2']]);
});

it('verify-email: a code typed for one address is not kept for the next', async () => {
    await open(VerifyEmailScreen, { email: 'a@example.org' });
    await press('verifyEmail.send');
    expect(all('TextInput')).toHaveLength(1);
    await navigate({ email: 'b@example.org' });
    expect(all('TextInput')).toHaveLength(0);
});
