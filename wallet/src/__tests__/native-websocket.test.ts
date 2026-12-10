// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The relay's socket on iOS goes through URLSession (TLS 1.3); each native
 * event reaches the socket it belongs to; anything else falls back to React
 * Native's WebSocket.
 */

const mockPlatform = { OS: 'ios' };
jest.mock('react-native', () => ({ Platform: mockPlatform }));

let mockListener: ((e: { id: number; type: string; data?: string }) => void) | null = null;
const mockNative = {
    wsOpen: jest.fn((url: string) => (url.startsWith('wss://') ? ++mockNext : -1)),
    wsSend: jest.fn(),
    wsClose: jest.fn(),
    addListener: jest.fn((_: string, f: (e: { id: number; type: string; data?: string }) => void) => {
        mockListener = f;
        return { remove: () => undefined };
    }),
};
let mockNext = 0;
jest.mock('expo-modules-core', () => ({ requireNativeModule: () => mockNative }));

function load() {
    let mod: typeof import('../../modules/native-ratls/src/websocket') | undefined;
    jest.isolateModules(() => {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        mod = require('../../modules/native-ratls/src/websocket');
    });
    return mod!;
}

beforeEach(() => {
    mockPlatform.OS = 'ios';
    mockListener = null;
    jest.clearAllMocks();
});

it('opens wss:// on URLSession on iOS and routes each event to its own socket', () => {
    const { openNativeWebSocket } = load();
    const a = openNativeWebSocket('wss://relay.privasys.org/relay?session=a')!;
    const b = openNativeWebSocket('wss://relay.privasys.org/relay?session=b')!;
    expect(a).not.toBeNull();
    expect(mockNative.addListener).toHaveBeenCalledTimes(1);
    const seen: string[] = [];
    a.onopen = () => seen.push('a open');
    a.onmessage = (e) => seen.push(`a ${e.data}`);
    a.onclose = () => seen.push('a close');
    b.onerror = () => seen.push('b error');
    const [idA, idB] = mockNative.wsOpen.mock.results.map((r) => r.value as number);
    mockListener!({ id: idA, type: 'open' });
    mockListener!({ id: idA, type: 'message', data: '{"type":"browser-waiting"}' });
    mockListener!({ id: idB, type: 'error' });
    mockListener!({ id: idA, type: 'close' });
    mockListener!({ id: idA, type: 'message', data: 'after close' });
    expect(seen).toEqual(['a open', 'a {"type":"browser-waiting"}', 'b error', 'a close']);
    a.send('hello');
    b.close();
    expect(mockNative.wsSend).toHaveBeenCalledWith(idA, 'hello');
    expect(mockNative.wsClose).toHaveBeenCalledWith(idB);
});

it('leaves anything else to React Native', () => {
    const { openNativeWebSocket } = load();
    expect(openNativeWebSocket('ws://localhost:8090/relay')).toBeNull();
    mockPlatform.OS = 'android';
    expect(load().openNativeWebSocket('wss://relay.privasys.org/relay')).toBeNull();
});
