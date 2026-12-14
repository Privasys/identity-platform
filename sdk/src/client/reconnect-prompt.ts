// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The ready-made screen for a channel that stopped (AuthFrame.reconnectPrompt):
 * why, a Reconnect button, and what to do while the wallet is asked. It runs
 * on the page, in the gate's theme tokens. Nothing in it is HTML from a
 * string: every text is set as text.
 */

import { themeProperties, type AuthTheme } from '../theme';
import type { AppChannel, ChannelEnd } from './types';
import { ConnectError } from './types';

/** What a page can change on the card. */
export interface ReconnectPromptOptions {
    /** Draw the card in this element instead of over the whole page. */
    container?: HTMLElement;
    /** Where the sign-in runs when the Privasys ID session ended (the
     *  element your page mounts its gate in); by default the gate's own
     *  presentation. */
    signInContainer?: HTMLElement;
    /**
     * Texts, to translate or reword: `title`, `button`, `waiting` (while the
     * wallet is asked), `close`, and one per reason (`workload-changed`,
     * `enc-changed`, `voucher-expired`, `signed-out`, `signed-in-again`,
     * `approval`, the default for any other approval). `{app}` is replaced
     * by the app's name.
     */
    texts?: Partial<Record<string, string>>;
}

const TEXTS: Record<string, string> = {
    title: 'Your secure connection needs you',
    button: 'Reconnect',
    waiting: 'Check your phone and approve in Privasys Wallet.',
    close: 'Close',
    'workload-changed': '{app} was updated since you last approved it. Your wallet will ask you to check the new version.',
    'enc-changed': 'The platform {app} runs on was upgraded since you last approved it. Your wallet will ask you to check it again.',
    'voucher-expired': 'Your approval of {app} has expired. Your wallet will ask you to approve it again.',
    'signed-out': 'Your Privasys ID session ended. Sign in again to carry on where you left off.',
    'signed-in-again': 'You signed in again somewhere else. Reconnect to carry on here.',
    approval: 'The secure connection to {app} needs your approval again. Your phone may ask you to approve it.',
};

interface Inputs extends ReconnectPromptOptions {
    appName: string;
    theme?: AuthTheme;
    ended: ChannelEnd | null;
    reconnect: (onApproval: (reason: string | null) => void) => Promise<AppChannel>;
}

/** The card's text for why the channel stopped. */
export function reasonText(ended: ChannelEnd | null, appName: string, texts?: Partial<Record<string, string>>): string {
    const t = (k: string): string | undefined => texts?.[k] ?? TEXTS[k];
    const key = !ended ? 'approval'
        : ended.needs === 'sign-in' ? (ended.reason === 'signed-in-again' ? 'signed-in-again' : 'signed-out')
        : ended.reason;
    const text = t(key) ?? t('approval')!;
    return text.split('{app}').join(appName);
}

export function showReconnectPrompt(inputs: Inputs): Promise<AppChannel> {
    const t = (k: string): string => (inputs.texts?.[k] ?? TEXTS[k]).split('{app}').join(inputs.appName);
    const host = document.createElement('div');
    host.setAttribute('role', 'dialog');
    host.setAttribute('aria-modal', inputs.container ? 'false' : 'true');
    const props = inputs.theme ? themeProperties(inputs.theme) : {};
    for (const [k, v] of Object.entries(props)) host.style.setProperty(k, v);
    const s = host.style;
    if (!inputs.container) {
        s.position = 'fixed'; s.inset = '0'; s.zIndex = '2147483646';
        s.display = 'flex'; s.alignItems = 'center'; s.justifyContent = 'center';
        s.background = 'rgba(0, 0, 0, 0.45)';
    }
    const card = document.createElement('div');
    const c = card.style;
    c.fontFamily = 'var(--pv-font, Inter, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif)';
    c.background = 'var(--pv-background, #ffffff)';
    c.color = 'var(--pv-text, #1d1d1f)';
    c.border = '1px solid var(--pv-border, #E2E8F0)';
    c.borderRadius = 'var(--pv-radius, 16px)';
    c.padding = '24px';
    c.maxWidth = '420px';
    c.width = 'calc(100% - 32px)';
    c.boxSizing = 'border-box';
    c.boxShadow = inputs.container ? 'none' : '0 20px 60px rgba(0, 0, 0, 0.25)';

    const title = document.createElement('h2');
    title.textContent = t('title');
    title.style.cssText = 'margin:0 0 8px;font-size:18px;font-weight:600;line-height:1.3';
    const why = document.createElement('p');
    why.textContent = reasonText(inputs.ended, inputs.appName, inputs.texts);
    why.style.cssText = 'margin:0 0 20px;font-size:14px;line-height:1.5;opacity:0.8';
    const status = document.createElement('p');
    status.setAttribute('role', 'status');
    status.style.cssText = 'margin:12px 0 0;font-size:13px;line-height:1.4;min-height:18px';
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = t('button');
    const b = button.style;
    b.width = '100%'; b.padding = '12px 16px'; b.font = 'inherit'; b.fontWeight = '600'; b.cursor = 'pointer';
    b.border = '1px solid var(--pv-primary, #1d1d1f)';
    b.borderRadius = 'var(--pv-radius, 999px)';
    b.background = 'var(--pv-primary, #1d1d1f)';
    b.color = 'var(--pv-primaryText, #ffffff)';
    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = t('close');
    close.style.cssText = 'display:block;margin:10px auto 0;background:none;border:0;font:inherit;font-size:13px;cursor:pointer;color:var(--pv-link, inherit);opacity:0.8';

    card.append(title, why, button, status, close);
    host.append(card);
    (inputs.container ?? document.body).append(host);

    return new Promise<AppChannel>((resolve, reject) => {
        let busy = false;
        const finish = (): void => { host.remove(); };
        close.addEventListener('click', () => {
            if (busy) return;
            finish();
            reject(new ConnectError('cancelled', 'Reconnect closed'));
        });
        button.addEventListener('click', () => {
            if (busy) return;
            busy = true;
            button.disabled = true;
            b.opacity = '0.6';
            status.textContent = '';
            inputs.reconnect(() => { status.textContent = t('waiting'); }).then((channel) => {
                finish();
                resolve(channel);
            }, (err: unknown) => {
                busy = false;
                button.disabled = false;
                b.opacity = '1';
                const cancelled = err instanceof ConnectError && err.code === 'cancelled';
                status.textContent = cancelled ? '' : String((err as Error)?.message ?? err);
            });
        });
        button.focus();
    });
}
