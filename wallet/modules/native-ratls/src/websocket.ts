// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A WebSocket on iOS's URLSession (ios/WebSockets.swift), with the subset of
 * the browser WebSocket interface the wallet uses. React Native's own iOS
 * WebSocket runs on SecureTransport, which has no TLS 1.3, and the
 * platform's fronts accept TLS 1.3 only. Certificate checks are the system's
 * own, as before.
 */

import { Platform } from 'react-native';
import { requireNativeModule } from 'expo-modules-core';

export interface WebSocketLike {
    onopen: (() => void) | null;
    onmessage: ((event: { data: string }) => void) | null;
    onerror: (() => void) | null;
    onclose: (() => void) | null;
    send: (text: string) => void;
    close: () => void;
}

interface WsEvent {
    id: number;
    type: 'open' | 'message' | 'error' | 'close';
    data?: string;
}

interface NativeWs {
    wsOpen: (url: string) => number;
    wsSend: (id: number, text: string) => void;
    wsClose: (id: number) => void;
    addListener: (name: 'onWebSocket', f: (e: WsEvent) => void) => { remove: () => void };
}

const sockets = new Map<number, WebSocketLike>();
let native: NativeWs | null | undefined;
let listening = false;

function nativeModule(): NativeWs | null {
    if (native !== undefined) return native;
    try {
        const m = Platform.OS === 'ios' ? (requireNativeModule('NativeRaTls') as Partial<NativeWs>) : null;
        native = m && typeof m.wsOpen === 'function' && typeof m.addListener === 'function' ? (m as NativeWs) : null;
    } catch {
        native = null;
    }
    return native;
}

function dispatch(e: WsEvent): void {
    const s = sockets.get(e.id);
    if (!s) return;
    switch (e.type) {
        case 'open':
            s.onopen?.();
            break;
        case 'message':
            s.onmessage?.({ data: e.data ?? '' });
            break;
        case 'error':
            s.onerror?.();
            break;
        case 'close':
            sockets.delete(e.id);
            s.onclose?.();
            break;
    }
}

/**
 * Open a wss:// WebSocket on URLSession, on iOS. Null where there is none
 * (Android, the web, an older native module, a URL that is not wss://): the
 * caller then uses React Native's WebSocket.
 */
export function openNativeWebSocket(url: string): WebSocketLike | null {
    const m = nativeModule();
    if (!m || !url.startsWith('wss://')) return null;
    if (!listening) {
        m.addListener('onWebSocket', dispatch);
        listening = true;
    }
    const id = m.wsOpen(url);
    if (id < 0) return null;
    const socket: WebSocketLike = {
        onopen: null,
        onmessage: null,
        onerror: null,
        onclose: null,
        send: (text) => m.wsSend(id, text),
        close: () => m.wsClose(id),
    };
    sockets.set(id, socket);
    return socket;
}
