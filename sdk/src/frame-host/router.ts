// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The one message listener: only the page this frame serves may drive it,
 * and each message type goes to its handler.
 */

import { platformScopeOf } from '../platforms';
import type { PlatformScope, SessionKey } from '../session';
import { loadPlatforms, messageKey } from './page-scope';
import { onInit, onGateStart } from './ceremony';
import { onLocale } from './locale';
import { onCheckSession, onRenewSession, onClearSession, onGetTokenForAudience } from './renewal';
import { fromServedPage } from './served-page';
import { messageAllowed } from './origin-client';
import { onVoucherRequest, onSessionRequest, onSessionResume, onSessionStreamCancel, onSessionStreamRequest, onSessionWsOpen, onSessionWsSend, onSessionWsClose } from './sealed-bridge';

export { fromServedPage, servedPageOrigin } from './served-page';

/** What every handler is given about the message it handles. */
export interface MessageContext {
    e: MessageEvent;
    data: any;
    /** The page's platform; null when it cannot be told. */
    pageScope: PlatformScope | null;
    /** The session the message names; null when it names none. */
    key: SessionKey | null;
}

const handlers: Record<string, (ctx: MessageContext) => Promise<void>> = {
    'privasys:init': onInit,
    'privasys:gate:start': onGateStart,
    'privasys:locale': onLocale,
    'privasys:check-session': onCheckSession,
    'privasys:renew-session': onRenewSession,
    'privasys:clear-session': onClearSession,
    'privasys:get-token-for-audience': onGetTokenForAudience,
    'privasys:voucher-request': onVoucherRequest,
    'privasys:session:request': onSessionRequest,
    'privasys:session:resume': onSessionResume,
    'privasys:session:stream-cancel': onSessionStreamCancel,
    'privasys:session:stream-request': onSessionStreamRequest,
    'privasys:session:ws-open': onSessionWsOpen,
    'privasys:session:ws-send': onSessionWsSend,
    'privasys:session:ws-close': onSessionWsClose,
};

/** Listen for the served page's messages and hand each to its handler. */
export function startRouter(): void {
    window.addEventListener('message', async (e: MessageEvent) => {
        const data = e.data;
        if (!data || typeof data.type !== 'string' || !data.type.startsWith('privasys:')) return;
        if (!fromServedPage(e)) return;
        // A site with no registered client: only its own origin, at the top.
        if (!messageAllowed(data, e.origin)) {
            console.warn('[privasys] a client named origin:<origin> is served only to that origin, in the top window');
            return;
        }
        // The page's platform, from the origin the browser reports for it. A
        // platform that cannot be told matches no session.
        const list = await loadPlatforms();
        const pageScope = list ? platformScopeOf(list, e.origin) : null;
        // The session this message is about; an init names its client in its
        // config and builds its own below.
        const key = messageKey(pageScope, data);

        const handler = handlers[data.type];
        if (handler) await handler({ e, data, key, pageScope });
    });
}
