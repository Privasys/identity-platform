// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

export { AuthFrame } from './client/auth-frame';
export { ApprovalRequiredError, ConnectError, DEFAULT_REQUEST_TIMEOUT, InsufficientCreditsError, RequestRefusedError, RequestTimeoutError, SealedHeadersError, UnsealedAnswerError } from './client/types';
export { SdkVersionError } from './frame-protocol';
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
export {
    fetchAttributeReferential,
    identifiesOf,
    isBillable,
    isGovVerified,
    marketplaceKeyOf,
    requestableAttributes,
} from './attributes';
export { CREDITS_PER_GBP, disclosureCost, formatCredits } from './attribute-pricing';
export type { CanonicalAttribute, Identifies } from './attributes';
export type { AttributeSectionId } from './attribute-pricing';
export type { AttributeSectionCopy } from './attributes-ui';
