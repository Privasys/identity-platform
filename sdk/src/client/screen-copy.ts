// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The words of the SDK's own screens, one set per situation. `{app}` is the
 * app's name. A page rewords or translates any of them with
 * {@link AuthFrameConfig.screenTexts}, keyed `<screen>.<part>`, for example
 * `new-version.heading`. Plain text only: every value is set as text.
 */

/** The art a screen shows (an own key of the illustration table). */
export type ScreenArt =
    | 'new-version' | 'platform' | 'phone' | 'secure-channel' | 'files-locked'
    | 'not-approved' | 'wait' | 'session' | 'update' | 'share-more';

export interface ScreenCopy {
    /** Which screen (its key in the table), for a headless page. */
    id: string;
    art: ScreenArt;
    /** Left panel (laptops): why this screen is shown. */
    title: string;
    description: string;
    bullets: string[];
    /** Right panel: the request line after the app's name, the heading, a line under it. */
    request: string;
    heading: string;
    text: string;
}

const C: Record<string, Omit<ScreenCopy, 'id'>> = {
    'new-version': {
        art: 'new-version',
        title: '{app} has a new version',
        description: 'The code that runs {app} changed since you last approved it. Before it opens your data again, your Privasys Wallet checks the new version against its published release.',
        bullets: ['Your data stays sealed in the enclave meanwhile.', 'The wallet shows what changed before you approve.', 'Nothing is sent to your phone until you choose.'],
        request: 'asks you to approve its new version',
        heading: 'Approve the new version',
        text: 'Your wallet checks the update, then you approve it there.',
    },
    platform: {
        art: 'platform',
        title: 'The platform {app} runs on was updated',
        description: '{app} runs inside a secure enclave. Its platform was updated, so your Privasys Wallet checks the new platform before {app} can reopen your secure connection.',
        bullets: ['{app} itself did not change.', 'Your data stays sealed in the enclave meanwhile.', 'Approving takes a tap in your wallet.'],
        request: 'asks for your approval',
        heading: 'Approve the updated platform',
        text: 'Your wallet checks the new platform, then you approve it there.',
    },
    expired: {
        art: 'new-version',
        title: 'Your approval of {app} has expired',
        description: 'Approvals of an app last a limited time. Approve {app} again in your Privasys Wallet to carry on where you left off.',
        bullets: ['Your data stays sealed in the enclave meanwhile.', 'Nothing is sent to your phone until you choose.'],
        request: 'asks for your approval again',
        heading: 'Approve {app} again',
        text: 'It takes a tap in your Privasys Wallet.',
    },
    invalid: {
        art: 'new-version',
        title: 'Your approval of {app} can no longer be used',
        description: 'The approval this browser holds for {app} was refused. Approve {app} again in your Privasys Wallet to carry on.',
        bullets: ['Your data stays sealed in the enclave meanwhile.', 'Nothing is sent to your phone until you choose.'],
        request: 'asks for your approval again',
        heading: 'Approve {app} again',
        text: 'It takes a tap in your Privasys Wallet.',
    },
    first: {
        art: 'secure-channel',
        title: 'Allow {app} to open a secure connection',
        description: 'Your Privasys Wallet checks that {app} runs in a genuine secure enclave, then lets this browser open an encrypted channel that only {app} can read.',
        bullets: ['The operator cannot read what you send.', 'Nothing is sent to your phone until you choose.'],
        request: 'asks for your approval',
        heading: 'Approve {app}',
        text: 'It takes a tap in your Privasys Wallet.',
    },
    spend: {
        art: 'phone',
        title: 'Let {app} use your credits',
        description: '{app} pays for what it does for you with your Privasys credits. Your wallet asks you to allow it, with a monthly limit you choose.',
        bullets: ['You choose the monthly limit.', 'Change or stop it at any time in your wallet.', 'You only pay for what you use.'],
        request: 'asks to use your credits',
        heading: 'Allow spending',
        text: 'Set a monthly limit in your Privasys Wallet.',
    },
    waiting: {
        art: 'phone',
        title: 'Approve on your phone',
        description: 'We sent a request to your Privasys Wallet. Open the notification and approve {app}. This page carries on by itself once you approve.',
        bullets: ['No notification? Open the wallet and go to Approvals.', 'The request expires after a few minutes; you can send it again.'],
        request: 'is waiting for your approval',
        heading: 'Check your phone',
        text: 'Approve {app} in your Privasys Wallet.',
    },
    'not-approved': {
        art: 'not-approved',
        title: '{app} was not approved',
        description: 'The request was not answered in time, so {app} stays closed for now. Nothing was opened, and your data is safe.',
        bullets: ['You can ask again whenever your phone is with you.'],
        request: 'was not approved',
        heading: 'Not approved',
        text: 'The request was not answered in time.',
    },
    unreachable: {
        art: 'not-approved',
        title: 'We could not reach your Privasys Wallet',
        description: 'The request could not be sent to your phone, so {app} stays closed for now. Your data is safe.',
        bullets: ['Check that your phone is online, then try again.', 'Signing in again with the wallet also lets this browser reach it.'],
        request: 'could not reach your wallet',
        heading: 'Could not reach your wallet',
        text: 'Try again in a moment.',
    },
    restoring: {
        art: 'secure-channel',
        title: 'Opening {app} securely',
        description: 'Before anything is sent, we check that {app} really runs in a genuine secure enclave, then open an encrypted channel that only it can read.',
        bullets: ['The operator cannot read what you send.', 'The check is repeated every time you connect.'],
        request: 'is opening',
        heading: 'Connecting securely',
        text: '',
    },
    busy: {
        art: 'wait',
        title: '{app} opens in a moment',
        description: '{app} was opened several times in the last minute, so it waits briefly before opening again. You don’t need to do anything.',
        bullets: ['This page opens it by itself when the time is up.'],
        request: 'opens in a moment',
        heading: 'Opening in {time}',
        text: 'You don’t need to do anything.',
    },
    'not-responding': {
        art: 'wait',
        title: '{app} is not responding',
        description: 'It may be restarting after an update. We keep trying and open it as soon as it answers. Your data is safe.',
        bullets: ['Nothing is lost: your work stays on this page.', 'You can try again yourself at any time.'],
        request: 'is not responding',
        heading: 'Trying again in {time}',
        text: '{app} may be restarting.',
    },
    'signed-out': {
        art: 'session',
        title: 'Sign in again to carry on',
        description: 'Your Privasys ID session ended. Sign in again and you carry on where you left off; your work is still on this page.',
        bullets: ['Nothing is sent to your phone until you choose.'],
        request: 'needs you to sign in again',
        heading: 'Your session ended',
        text: '',
    },
    'signed-in-again': {
        art: 'session',
        title: 'You signed in again elsewhere',
        description: 'You signed in to {app} again in another tab or window. Reconnect here to carry on where you left off.',
        bullets: ['Nothing is sent to your phone until you choose.'],
        request: 'needs you to reconnect',
        heading: 'Reconnect to carry on',
        text: '',
    },
    'update-needed': {
        art: 'update',
        title: 'This page needs an update',
        description: 'This page is older than the sign-in it uses. Reloading the page gets the latest version.',
        bullets: ['Your session and your data are not affected.'],
        request: 'needs an update',
        heading: 'Reload to continue',
        text: '',
    },
    'no-credits': {
        art: 'share-more',
        title: '{app} can\u2019t ask for these details right now',
        description: 'The details {app} asks for are paid for by {app}, and its account cannot cover them at the moment. Nothing was shared, and nothing was charged to you.',
        bullets: ['You can try again later.', 'The people who run {app} can top up their account.'],
        request: 'can\u2019t ask for these details right now',
        heading: 'Not available right now',
        text: 'Nothing was shared, and nothing was charged to you.',
    },
    'signin-unavailable': {
        art: 'wait',
        title: 'Privasys ID can’t be reached right now',
        description: 'We can’t open the sign-in at the moment. It opens by itself as soon as Privasys ID is back, or you can try now.',
        bullets: ['Nothing is lost: your work stays on this page.'],
        request: 'can’t reach Privasys ID',
        heading: 'Trying again in {time}',
        text: 'The sign-in opens by itself.',
    },
};

/** Words of buttons and links, and the banner. */
const W: Record<string, string> = {
    approve: 'Approve in Privasys Wallet',
    'approve-hint': 'Notification',
    'not-now': 'Not now',
    'send-again': 'Send the notification again',
    cancel: 'Cancel',
    'ask-again': 'Ask again',
    'try-again': 'Try again',
    'try-now': 'Try now',
    close: 'Close',
    'sign-in': 'Sign in again',
    reconnect: 'Reconnect',
    reload: 'Reload the page',
    'time-left': 'Time left',
    'step-signed-in': 'Signed in with Privasys ID',
    'step-checked': 'Enclave verified',
    'step-channel': 'Opening the encrypted channel',
    banner: 'Reconnecting securely. Your work stays here.',
    'banner-approval': '{app} needs your approval to carry on.',
    'banner-approve': 'Approve',
    'secured-by': 'Secured by ',
};

export type Texts = Partial<Record<string, string>> | undefined;

function fill(s: string, app: string, extra?: Record<string, string>): string {
    let out = s.split('{app}').join(app);
    for (const [k, v] of Object.entries(extra ?? {})) out = out.split(`{${k}}`).join(v);
    return out;
}

/** The words of one screen, with the page's overrides. */
export function screenCopy(id: string, app: string, texts?: Texts, extra?: Record<string, string>): ScreenCopy {
    const known = Object.prototype.hasOwnProperty.call(C, id);
    const base = known ? C[id] : C['first'];
    const o = (part: string): string | undefined => texts?.[`${id}.${part}`];
    const bullets = [0, 1, 2, 3, 4].map((i) => o(`bullet${i + 1}`) ?? base.bullets[i]).filter((b): b is string => !!b);
    return {
        id: known ? id : 'first',
        art: base.art,
        title: fill(o('title') ?? base.title, app, extra),
        description: fill(o('description') ?? base.description, app, extra),
        bullets: bullets.map((b) => fill(b, app, extra)),
        request: fill(o('request') ?? base.request, app, extra),
        heading: fill(o('heading') ?? base.heading, app, extra),
        text: fill(o('text') ?? base.text, app, extra),
    };
}

/** A button's, link's or banner's words. */
export function word(key: string, app: string, texts?: Texts): string {
    return fill(texts?.[key] ?? W[key] ?? key, app);
}

/** The screen that explains why a channel needs the wallet again. */
export function approvalScreen(reason: string | null): string {
    switch (reason) {
        case 'workload-changed': return 'new-version';
        case 'enc-changed': return 'platform';
        case 'voucher-expired': return 'expired';
        case 'voucher-invalid':
        case 'rejected':
            return 'invalid';
        case 'spend-consent-required': return 'spend';
        default: return 'first';
    }
}

/** A countdown as m:ss. */
export function clock(ms: number): string {
    const s = Math.max(0, Math.ceil(ms / 1000));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
