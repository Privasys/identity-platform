// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The hosted client bundle (`privasys-auth-client.iife.js`), as the global
 * `Privasys`: {@link AuthFrame} for every site, and {@link IdpGate} for the
 * identity provider's own pages.
 */

export { AuthFrame } from './client/auth-frame';
export { ApprovalRequiredError, ConnectError, DEFAULT_REQUEST_TIMEOUT, InsufficientCreditsError, RequestRefusedError, RequestTimeoutError, SealedHeadersError, UnsealedAnswerError } from './client/types';
export { SdkVersionError } from './frame-protocol';
export { IdpGate } from './idp';

// Types only (nothing at run time): published with the bundle as
// privasys-auth-client.d.ts, so a page that loads the bundle has them.
export type {
    AppChannel,
    AppRequestInit,
    AppResponse,
    AppStreamResponse,
    AppWebSocket,
    AttributeDisclosure,
    AuthFrameConfig,
    ChannelEnd,
    GateOutcome,
    Session,
} from './client/types';
export type { ChannelWebSocket, ChannelWebSocketOptions } from './client/web-compat';
export type { ReconnectPromptOptions } from './client/reconnect-prompt';
export type { GateChoice, GateControls, GateOptions, GateState } from './gate-headless';
export type { AuthTheme } from './theme';
