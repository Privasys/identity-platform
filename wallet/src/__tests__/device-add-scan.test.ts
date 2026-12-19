// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The new device scanning its owner's other device: it shows its own code only
 * once privasys.id took its pairing link. A used invite (409), or any other
 * refusal, shows an error and no code.
 */

jest.mock('@expo/vector-icons/Ionicons', () => 'Ionicons');
jest.mock('react-native', () => ({
    ActivityIndicator: 'ActivityIndicator',
    KeyboardAvoidingView: 'KeyboardAvoidingView',
    Platform: { OS: 'ios' },
    Pressable: 'Pressable',
    ScrollView: 'ScrollView',
    StyleSheet: { create: (x: unknown) => x },
    TextInput: 'TextInput',
    View: 'View',
}));
jest.mock('react-native-safe-area-context', () => ({ useSafeAreaInsets: () => ({ top: 0, bottom: 0 }) }));
jest.mock('react-i18next', () => ({ useTranslation: () => ({ t: (k: string) => k }) }));
jest.mock('@react-navigation/native', () => ({ useIsFocused: () => true }));
jest.mock('expo-router', () => ({ useRouter: () => ({ replace: jest.fn(), back: jest.fn(), canGoBack: () => true }) }));
jest.mock('expo-camera', () => ({
    CameraView: 'CameraView',
    useCameraPermissions: () => [{ granted: true, canAskAgain: true }, jest.fn()],
}));
jest.mock('@/components/QrCode', () => ({ QrCode: 'QrCode' }));
jest.mock('@/components/SubPageHeader', () => ({ SubPageHeader: 'SubPageHeader' }));
jest.mock('@/components/Themed', () => ({ Text: 'Text', usePalette: () => ({}) }));
jest.mock('@/hooks/useLargeScreen', () => ({ useLargeScreen: () => false }));
jest.mock('@/services/device-flows', () => {
    class DeviceError extends Error {
        reason: string;
        constructor(r: string, m: string) {
            super(m);
            this.reason = r;
        }
    }
    return {
        DeviceError,
        openPairing: jest.fn(async () => ({ version: 2, slot: 'slot', publicKey: 'hash', holderKeys: null, expiresAt: Date.now() + 600_000 })),
        waitForTransfer: jest.fn(() => new Promise(() => undefined)),
        installTransfer: jest.fn(),
        closePairing: jest.fn(),
    };
});
jest.mock('@/services/devices', () => ({
    pairingLink: () => 'privasys-wallet://pair?v=2&s=slot&h=hash',
    pairingCheckCode: () => '123 456',
    sameCode: () => true,
}));
const mockAnswer = jest.fn();
jest.mock('@/services/device-invite', () => ({
    answerInvite: (...a: unknown[]) => mockAnswer(...a),
    parseInviteLink: (s: string) => (s === 'invite-code' ? 'inv' : null),
}));

import { createElement as h } from 'react';
import TestRenderer, { act, type ReactTestRenderer } from 'react-test-renderer';

import DeviceAddScreen from '@/routes/device-add';
import { DeviceError } from '@/services/device-flows';

const flush = () => act(async () => {
    await new Promise((r) => setTimeout(r, 0));
});

async function scanned(answer: () => Promise<void>): Promise<ReactTestRenderer> {
    mockAnswer.mockImplementation(answer);
    let r!: ReactTestRenderer;
    await act(async () => {
        r = TestRenderer.create(h(DeviceAddScreen));
    });
    await flush();
    // Showing its own code first, as today; then the holder chooses to scan.
    expect(r.root.findAll((n) => n.props.testID === 'device-add-check' && typeof n.type === 'string')).toHaveLength(1);
    await act(async () => r.root.find((n) => n.props.testID === 'device-add-scan' && typeof n.type === 'string').props.onPress());
    await flush();
    expect(r.root.findAll((n) => n.props.testID === 'device-add-check' && typeof n.type === 'string')).toHaveLength(0);
    const camera = r.root.find((n) => (n.type as unknown) === 'CameraView');
    // Another code is ignored; the other device's is posted.
    await act(async () => camera.props.onBarcodeScanned({ data: 'something else' }));
    expect(mockAnswer).not.toHaveBeenCalled();
    await act(async () => camera.props.onBarcodeScanned({ data: 'invite-code' }));
    await flush();
    expect(mockAnswer).toHaveBeenCalledWith('inv', 'privasys-wallet://pair?v=2&s=slot&h=hash');
    return r;
}

const codes = (r: ReactTestRenderer) => r.root.findAll((n) => n.props.testID === 'device-add-check' && typeof n.type === 'string');
const failed = (r: ReactTestRenderer) => r.root.findAll((n) => n.props.testID === 'device-add-scan-failed' && typeof n.type === 'string');

beforeEach(() => mockAnswer.mockReset());

describe('the new device scanning the other device’s code', () => {
    it('shows its code once privasys.id took its link', async () => {
        const r = await scanned(async () => undefined);
        expect(codes(r)).toHaveLength(1);
        expect(failed(r)).toHaveLength(0);
    });

    it.each([
        ['a used invite (409)', 'used'],
        ['an expired invite (404)', 'expired'],
        ['any other refusal', 'network'],
    ])('shows no code after %s', async (_what, reason) => {
        const r = await scanned(async () => {
            throw new DeviceError(reason as never, 'refused');
        });
        expect(codes(r)).toHaveLength(0);
        expect(failed(r)).toHaveLength(1);
    });
});
